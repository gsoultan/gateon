// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who is on a list of malicious addresses gets nowhere.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use beerus::Result;
use gateon_proto::v1;
use kinetio::net::TcpListener;
use kinetio_http::{Config, CoreServer, Request, Response, Service, StatusCode};

use super::tests::{Around, ask, with_env};
use crate::domain::audit;
use crate::domain::network::Network;
use crate::domain::threat::{Finding, Outcome, Sighting};
use crate::transport::exposition;
use crate::usecase::{Control, Note};

/// Publishes a list, or says that it cannot.
#[derive(Clone, Default)]
struct Publisher {
    list: Rc<RefCell<Option<&'static str>>>,
    asked: Rc<Cell<u32>>,
}

impl Service for Publisher {
    async fn call(&self, _: Request<'_>) -> Response {
        self.asked.set(self.asked.get() + 1);
        match *self.list.borrow() {
            Some(list) => Response::text(list),
            None => Response::new(StatusCode::TOO_MANY_REQUESTS),
        }
    }
}

fn set(control: &Control, urls: &[String], threshold: f64) -> Result<()> {
    let of = v1::IPReputationConfig { enabled: true, feed_urls: urls.to_vec(), block_threshold: threshold, ..<_>::default() };
    let advanced = Some(v1::SecurityAdvancedConfig { ip_reputation: Some(of), ..<_>::default() });
    let note =
        Note { who: "a".into(), ip: [127, 0, 0, 1].into(), action: "update", resource: "settings", details: String::new() };
    control.save_settings(v1::GlobalConfig { security_advanced: advanced, ..v1::GlobalConfig::default() }, true, note)
}

/// Has something found of a client that was let through.
pub(super) fn before(control: &Control, client: [u8; 4], score: f64) {
    let (client, finding) = (Some(client.into()), Finding { outcome: Outcome::Detected, score, ..Finding::default() });
    let text = String::new;
    control.witness(finding, (client, "r"), |finding| Sighting {
        finding,
        client,
        print: text(),
        route: text(),
        method: text(),
        uri: text(),
        agent: text(),
        headers: text(),
        reputation: 100.0,
        at: audit::now(),
    });
}

/// What a request from there is answered.
async fn status(to: SocketAddr, client: &str) -> Result<String> {
    let head = format!("GET /r/a\nX-Forwarded-For: {client}");
    Ok(ask(to, &head, "").await?.0.get(9..12).unwrap_or_default().to_owned())
}

/// Runs `test` with a publisher of a list, and where that is.
fn with_list(test: impl AsyncFnOnce(SocketAddr, &Arc<Control>, &Publisher, &str) -> Result<()>) -> Result<()> {
    let allowed = |env: &mut crate::config::Env| env.never_blocked.extend(Network::parse("11.0.0.8"));
    with_env(
        allowed,
        |_| Ok(()),
        &[],
        async |to, Around { control, .. }| {
            let (publisher, listener) = (Publisher::default(), TcpListener::bind("127.0.0.1:0")?);
            let url = format!("http://{}/list", listener.local_addr()?);
            let of = publisher.clone();
            let served =
                kinetio::spawn(async move { drop(CoreServer::new(of, Config::default()).listen(listener).serve().await) });
            *publisher.list.borrow_mut() = Some("11.0.0.0/24 # bad\n127.0.0.1\n0.0.0.0/0\n");
            let done = test(to, &control, &publisher, &url).await;
            served.abort();
            done
        },
    )
}

#[test]
fn who_is_on_a_list_is_turned_away() -> Result<()> {
    with_list(async |to, control, _, url| {
        assert!(control.renew_feeds().await.is_none(), "nobody has chosen one");
        set(control, &[url.to_owned()], 0.0)?;
        assert_eq!(status(to, "11.0.0.7").await?, "200");
        let (entries, left) = control.renew_feeds().await.unwrap_or_default();
        assert_eq!((entries, left.len()), (2, 1), "{left:?}");
        assert!(control.renew_feeds().await.is_none(), "once is enough");
        // Nobody steps around it with a preflight; this host itself is let in,
        // and who the operator knows better.
        for (client, expected) in [("11.0.0.7", "403"), ("127.0.0.1", "200"), ("11.0.0.8", "200"), ("11.0.1.7", "200")] {
            assert_eq!(status(to, client).await?, expected, "{client}");
        }
        let preflight = "OPTIONS /r/a\nX-Forwarded-For: 11.0.0.7\nOrigin: https://a.b\nAccess-Control-Request-Method: PUT";
        assert!(ask(to, preflight, "").await?.0.starts_with("http/1.1 403"));
        let numbers = exposition::text(control);
        assert!(numbers.contains("\ngateon_ip_feed_entries 2\n"), "{numbers}");
        assert!(numbers.contains("\ngateon_ip_feed_entries_refused_total{reason=\"too_wide\"} 1\n"), "{numbers}");
        // What it did before is known to have come from somebody who is out.
        before(control, [11, 0, 0, 7], 0.0);
        control.tend_threats()?;
        let found = control.findings(&v1::ListSecurityThreatsRequest::default())?.threats;
        assert!(found.len() == 2 && found.iter().all(|one| one.mitigated), "{found:?}");
        assert!(found.iter().any(|one| one.r#type == "ip_mitigation" && one.score == 0.0), "{found:?}");
        assert!(control.threat([11, 0, 0, 7].into()) == 0.0, "it has done nothing here");
        Ok(())
    })
}

#[test]
fn a_list_is_in_force_as_long_as_that_is_wanted() -> Result<()> {
    with_list(async |to, control, publisher, url| {
        let (one, two) = ([url.to_owned()], [url.to_owned(), format!("{url}?2")]);
        set(control, &one, 0.0)?;
        assert!(control.renew_feeds().await.is_some());
        // Who wants to know and not to act says so, and is obeyed at once.
        for (threshold, expected) in [(101.0, "200"), (90.0, "403")] {
            set(control, &one, threshold)?;
            assert_eq!(status(to, "11.0.0.7").await?, expected);
        }
        // Another that cannot be had takes nothing away.
        *publisher.list.borrow_mut() = None;
        set(control, &two, 0.0)?;
        let (entries, left) = control.renew_feeds().await.unwrap_or_default();
        assert_eq!((entries, left.len(), publisher.asked.get()), (2, 2, 3), "{left:?}");
        assert_eq!(status(to, "11.0.0.7").await?, "403");
        set(control, &[], 0.0)?;
        assert_eq!(status(to, "11.0.0.7").await?, "200");
        assert!(control.renew_feeds().await.is_none() && control.feed_numbers().entries == 0);
        Ok(())
    })
}
