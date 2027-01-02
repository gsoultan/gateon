// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Judging what other gateways let through, and writing down what a model is
//! taught to judge by.

use std::cell::RefCell;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, stdout};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use beerus::app::Lifecycle;
use beerus::{App, BoxFuture, Code, Ctx, Error, Logger, Result, Server};
use kinetio::net::TcpListener;
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Config, ConnectionLimit, CoreServer, Shutdown};

use super::Words;
use crate::domain::fail::invalid;
use crate::transport::Advice;
use crate::usecase::{Export, Judge, Model, Strict, socket};

/// The largest question: a gateway sends 32 requests of some 6 KiB.
const MOST_BODY: usize = 1024 * 1024;
const MOST_HEAD: usize = 16 * 1024;
/// How many gateways can be connected at once.
const CONNECTIONS: usize = 256;

fn number<T: std::str::FromStr>(words: &Words<'_>, name: &str, usual: T) -> Result<T> {
    words.option(name).map_or(Ok(usual), |text| text.parse().map_err(|_| invalid(format!("{name} {text:?} is no number for it"))))
}

/// What is asked for well, and cannot be had.
fn cannot(of: &dyn std::fmt::Display, e: &dyn std::fmt::Display) -> Error {
    Error::new(Code::UNAVAILABLE, format!("{of}: {e}"))
}

/// Writes the rows that a model is taught on.
pub fn export(words: &[String]) -> Result<()> {
    let words = Words::read(words, &[], &["--attacks", "--clean", "--paranoia", "--per-template"])?;
    if let Some(word) = words.plain.first() {
        return Err(invalid(format!("{word:?} is one word too many")));
    }
    if words.option("--attacks").is_none() || words.option("--clean").is_none() {
        return Err(invalid("a model has to see both: --attacks and --clean name the files"));
    }
    let most = number(&words, "--per-template", 20)?;
    if most == 0 {
        return Err(invalid("--per-template is at least 1"));
    }
    let strict = Strict::new(number(&words, "--paranoia", 4)?, true)?;
    let mut rows = Export::new(strict, most, BufWriter::new(stdout().lock()))?;
    for (of, is_attack) in [("--attacks", true), ("--clean", false)] {
        for (_, path) in words.options.iter().filter(|(name, _)| *name == of) {
            let named = |e: &dyn std::fmt::Display| cannot(path, e);
            let file = File::open(path).map_err(|e| named(&e))?;
            rows.add(BufReader::new(file), is_attack).map_err(|e| named(&e.message))?;
        }
    }
    let left = rows.end()?;
    eprintln!(
        "gateon export-waf-features: {} attack and {} clean rows; left out {} that are like {most} others and {} that are called \
         clean and that the strict rules are sure of",
        left.attacks, left.clean, left.repeated, left.doubtful
    );
    Ok(())
}

/// How a judge is set up.
#[derive(Clone)]
struct Wanted {
    addr: SocketAddr,
    tls: Option<Arc<ServerConfig>>,
    level: u8,
    model: Option<Model>,
    token: String,
}

fn secret(name: &str) -> String {
    std::env::var(name).unwrap_or_default().trim().to_owned()
}

impl Wanted {
    fn read(words: &[String], secret: impl Fn(&str) -> String) -> Result<Self> {
        let options = ["--listen", "--cert", "--key", "--paranoia", "--judge", "--mimir-url", "--mimir-model", "--threshold"];
        let words = Words::read(words, &[], &options)?;
        if let Some(word) = words.plain.first() {
            return Err(invalid(format!("{word:?} is one word too many")));
        }
        let text = |name: &str| words.option(name).unwrap_or_default().trim().to_owned();
        let model = match words.option("--judge").unwrap_or("rules") {
            "rules" => None,
            "mimir" => Some(Model {
                url: text("--mimir-url"),
                name: text("--mimir-model"),
                key: secret("GATEON_MIMIR_API_KEY"),
                threshold: number(&words, "--threshold", 80)?,
            }),
            _ => return Err(invalid("--judge is rules or mimir")),
        };
        let listen = words.option("--listen").unwrap_or("127.0.0.1:8787");
        let addr = socket(listen)?;
        let tls = match (words.option("--cert"), words.option("--key")) {
            (None, None) => None,
            (Some(cert), Some(key)) => Some(Arc::new(tls(cert, key)?)),
            _ => return Err(invalid("--cert and --key go together")),
        };
        Ok(Self { addr, tls, level: number(&words, "--paranoia", 4)?, model, token: secret("GATEON_WAF_ADVISORY_TOKEN") })
    }
}

fn tls(cert: &str, key: &str) -> Result<ServerConfig> {
    let read = |path: &str| fs::read_to_string(path).map_err(|e| cannot(&path, &e));
    ServerConfig::from_pem(&read(cert)?, &read(key)?).map_err(|e| cannot(&format!("{cert} and {key}"), &e))
}

/// Judges until it is told to stop.
pub fn judge(words: &[String]) -> Result<()> {
    let wanted = Wanted::read(words, secret)?;
    // One core hears them; what takes time is done beside it.
    beerus::serve(1, |_| {
        let log = Logger::default();
        App::new("gateon advisory-worker").logger(log.clone()).server(Seat::new(wanted.clone(), log))
    })
}

/// Where a judge can be asked.
struct Seat {
    wanted: RefCell<Option<Wanted>>,
    log: Logger,
    requests: Shutdown,
    life: Lifecycle,
}

fn limits() -> Config {
    let mut config = Config::default();
    (config.max_body_size, config.max_head_size) = (MOST_BODY, MOST_HEAD);
    (config.handshake_timeout, config.request_timeout) = (Duration::from_secs(5), Duration::from_secs(15));
    (config.keep_alive_timeout, config.shutdown_grace) = (Duration::from_secs(120), Duration::from_secs(10));
    config
}

impl Seat {
    fn new(wanted: Wanted, log: Logger) -> Self {
        Self { wanted: RefCell::new(Some(wanted)), log, requests: Shutdown::new(), life: Lifecycle::new() }
    }

    async fn run(&self, wanted: Wanted) -> Result<()> {
        let by = if wanted.model.is_some() { "mimir" } else { "rules" };
        let judge = Judge::new(&wanted.token, wanted.level, wanted.model, &self.log).await?;
        let listener = TcpListener::bind(wanted.addr).map_err(|e| cannot(&wanted.addr, &e))?;
        if wanted.tls.is_none() && !wanted.addr.ip().is_loopback() {
            self.log.warn("requests and the token come here unencrypted; --cert and --key change that", &[]);
        }
        let about: [(&str, &dyn std::fmt::Display); 3] =
            [("addr", &listener.local_addr()?), ("by", &by), ("paranoia", &wanted.level)];
        self.log.info("the advisory worker is listening", &about);
        let server = CoreServer::new(Advice(judge), limits()).with_shutdown(self.requests.clone());
        let server = server.limit_connections(&ConnectionLimit::new(CONNECTIONS));
        let server = match wanted.tls {
            Some(tls) => server.listen_tls(listener, tls),
            None => server.listen(listener),
        };
        server.serve().await.map_err(Error::from)
    }
}

impl Server for Seat {
    fn serve(&self, _: Ctx) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let _running = self.life.start();
            let wanted = self.wanted.take();
            match wanted {
                Some(wanted) => self.run(wanted).await,
                None => Ok(()),
            }
        })
    }

    fn shutdown(&self, ctx: Ctx) -> BoxFuture<'_, Result<()>> {
        self.requests.shutdown();
        Box::pin(async move { self.life.stop_and_wait(&ctx).await })
    }

    fn name(&self) -> String {
        "advisory worker".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(said: &str) -> Result<Wanted> {
        let words: Vec<_> = said.split_whitespace().map(str::to_owned).collect();
        Wanted::read(&words, |name| format!("of {name}"))
    }

    #[test]
    fn the_worker_is_what_the_words_say() -> Result<()> {
        let usual = read("")?;
        assert_eq!(
            (usual.addr.to_string().as_str(), usual.level, usual.token.as_str()),
            ("127.0.0.1:8787", 4, "of GATEON_WAF_ADVISORY_TOKEN")
        );
        assert!(usual.model.is_none() && usual.tls.is_none());
        let other = read("--listen :9 --paranoia 2 --judge mimir --mimir-url http://[::1]:5 --mimir-model m --threshold 7")?;
        assert!(other.addr.ip().is_unspecified() && other.addr.port() == 9 && other.level == 2);
        let model = other.model.map(|model| (model.url, model.name, model.key, model.threshold));
        assert_eq!(model, Some(("http://[::1]:5".into(), "m".into(), "of GATEON_MIMIR_API_KEY".into(), 7)));
        for said in [
            "now",
            "--judge me",
            "--cert /c",
            "--key /k",
            "--cert /none --key /none",
            "--paranoia x",
            "--listen here",
            "--judge mimir --threshold -1",
        ] {
            assert!(read(said).is_err(), "{said}");
        }
        Ok(())
    }

    #[test]
    fn rows_need_attacks_and_clean_requests() {
        for (said, says) in [
            ("", "--attacks and --clean"),
            ("--attacks /none", "--attacks and --clean"),
            ("--clean /none", "--attacks and --clean"),
            ("--attacks /none --clean /none --per-template 0", "at least 1"),
            ("--attacks /none --clean /none --paranoia 9", "from 1 to 4"),
            ("--attacks /none --clean /none x", "one word too many"),
            ("--attacks /none --clean /none", "/none: No such file"),
        ] {
            let words: Vec<_> = said.split_whitespace().map(str::to_owned).collect();
            let done = export(&words);
            assert!(done.as_ref().is_err_and(|e| e.message.contains(says)), "{said}: {done:?}");
        }
    }
}
