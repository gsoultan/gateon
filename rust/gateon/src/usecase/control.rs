// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The control plane: the configuration, and the accounts once there is a
//! database to keep them in.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use beerus::{Code, Error, Level, Result};
use gateon_proto::v1;

use super::accounts::Accounts;
use super::objects::Objects;
use super::setup::Token;
use super::study::Study;
use super::trail::Trail;
use crate::config::{Env, Globals};
use crate::data::host::Meter;
use crate::data::{Db, Place, Records};
use crate::domain::budget::Budget;
use crate::domain::token::Session;

/// How often a database that is down is tried again.
const AGAIN: Duration = Duration::from_secs(5);

/// What every transport of the management API works on. One for the whole
/// process.
#[derive(Debug)]
pub struct Control {
    pub(super) env: Env,
    pub(super) globals: Globals,
    pub(super) standing: RwLock<Standing>,
    /// When opening the database last failed; held while it is tried.
    tried: Mutex<Option<Instant>>,
    /// Held while setup runs, which it does once.
    pub(super) token: Mutex<Option<Token>>,
    budget: Budget,
    pub(super) objects: Objects,
    pub(super) trail: Trail,
    /// Held while the settings are replaced: each save starts from what the
    /// one before it stored.
    pub(super) saving: Mutex<()>,
    pub(super) started: Instant,
    pub(super) meter: Mutex<Meter>,
    /// When each API token was last seen to be used.
    pub(super) seen: Mutex<HashMap<String, i64>>,
    /// What was found in the objects when they were last looked through.
    pub(super) study: Mutex<Option<Arc<Study>>>,
    /// When the certificates end.
    pub(super) known: Mutex<super::measure::Known>,
    /// Whether the Internet could be reached when it was last tried, and how
    /// long that took.
    pub(super) reached: Mutex<Option<Result<Duration, String>>>,
    /// From where the Internet sees this host.
    pub(super) seen_from: super::public_address::Seen,
    pub(super) geoip_tried: super::geoip_update::Tried,
    /// Whether there is a newer release.
    pub(super) updates: super::updates::Updates,
    pub(super) antivirus: super::antivirus::Antivirus,
    /// Where others are asked; the tests have their own.
    pub(super) services_at: Mutex<super::cloudflare::ServicesAt>,
    pub(super) publishing: super::publish::Publishing,
    pub(super) journal: super::journal::Journal,
    pub(super) canaries: super::canary::Canaries,
    /// Who puts findings in words.
    pub(super) assistant: super::assistant::Assistant,
    pub(super) plans: super::plan::Plans,
    pub(super) listened: super::doors::Listened,
    /// What the bodies take that are held.
    pub(super) holding: super::holding::Holding,
    /// How much requests have had written in the log.
    pub(super) quota: super::quota::Quota,
    /// What was found out about requests.
    pub(super) found: super::threats::Found,
    /// How often each thing was found.
    pub(super) marks: super::marks::Marks,
    /// Who and what the traffic was about.
    pub(super) throng: super::throng::Throng,
    /// How many requests there were when somebody last looked.
    pub(super) pace: Mutex<super::measure::Pace>,
    /// Where its firewalls write what they decided.
    pub(super) ledgers: super::ledgers::Ledgers,
    /// What it learned from requests.
    pub(super) lessons: super::lessons::Lessons,
    /// What shows its hosts to be ours.
    pub(super) mark: super::on_demand::Mark,
    /// How often a certificate or a key was written.
    pub(super) written: std::sync::atomic::AtomicU64,
    /// The backends that were looked up.
    pub(super) discovered: super::discovery::Discovered,
    /// Who is turned away by a block.
    pub(super) barred: super::barred::Barred,
    /// How the clients have behaved.
    pub(super) conduct: super::conduct::Conduct,
    /// How many large bodies the firewall looks through.
    pub(super) walls: std::sync::atomic::AtomicUsize,
    /// What is known of the crawlers of AI vendors.
    pub(super) crawlers: super::crawlers::Crawlers,
    /// Who is on the lists of malicious addresses.
    pub(super) feeds: super::feeds::Feeds,
    /// What is made of requests that the firewall let through: who tried
    /// until it did, and what somebody else says of them.
    pub(super) hindsight: (super::searches::Searches, super::advisor::Advisor),
    /// The traces on their way to the disk.
    pub(super) tracing: super::tracing::Tracing,
    /// Of whom others are asked.
    pub(super) opinions: super::opinions::Opinions,
    /// Whether a large file is being received: one at a time, or they could
    /// fill the disk.
    pub receiving: AtomicBool,
}

/// Whether there are accounts to sign in to.
#[derive(Debug)]
pub(super) enum Standing {
    /// The database is open.
    Open(Arc<Accounts>, Db),
    /// Nobody has set the gateway up.
    New,
    /// The configured database could not be opened.
    Down(String),
}

fn down(why: &str) -> Error {
    Error::new(Code::UNAVAILABLE, format!("sign-in is unavailable: {why}"))
}

/// Makes the data directory, and the settings where they come from a seed:
/// says whether they do.
fn prepared(env: &Env) -> Result<bool> {
    std::fs::create_dir_all(&env.data_dir)?;
    Globals::sow(env.start.seed.as_deref(), &env.files.global)
}

impl Control {
    /// Opens what the configuration names. A database that is down is not an
    /// error: the gateway goes on carrying traffic, and tries again.
    ///
    /// # Errors
    /// When the configuration cannot be used.
    pub fn open(env: Env) -> Result<Arc<Self>> {
        let is_sown = prepared(&env)?;
        Self {
            budget: Budget::new(env.sign_ins_per_minute),
            globals: Globals::load(&env.files.global, env.encryption_key.as_deref())?,
            env,
            standing: RwLock::new(Standing::New),
            tried: Mutex::new(None),
            token: Mutex::new(None),
            objects: Objects::default(),
            trail: Trail::default(),
            saving: Mutex::new(()),
            started: Instant::now(),
            meter: Mutex::default(),
            seen: Mutex::default(),
            study: Mutex::default(),
            known: Mutex::default(),
            reached: Mutex::default(),
            seen_from: super::public_address::Seen::default(),
            geoip_tried: super::geoip_update::Tried::default(),
            updates: super::updates::Updates::default(),
            antivirus: super::antivirus::Antivirus::default(),
            services_at: Mutex::default(),
            publishing: super::publish::Publishing::default(),
            journal: super::journal::Journal::default(),
            canaries: super::canary::Canaries::default(),
            assistant: super::assistant::Assistant::default(),
            plans: super::plan::Plans::default(),
            listened: super::doors::Listened::default(),
            holding: super::holding::Holding::default(),
            quota: super::quota::Quota::default(),
            found: super::threats::Found::default(),
            marks: <_>::default(),
            throng: <_>::default(),
            pace: <_>::default(),
            ledgers: <_>::default(),
            lessons: <_>::default(),
            mark: <_>::default(),
            written: <_>::default(),
            discovered: <_>::default(),
            barred: <_>::default(),
            conduct: <_>::default(),
            walls: <_>::default(),
            crawlers: super::crawlers::Crawlers::default(),
            feeds: super::feeds::Feeds::default(),
            opinions: super::opinions::Opinions::default(),
            tracing: <_>::default(),
            hindsight: <_>::default(),
            receiving: AtomicBool::new(false),
        }
        .begun(is_sown)
    }

    fn begun(mut self, is_sown: bool) -> Result<Arc<Self>> {
        if is_sown {
            self.log(Level::Info, "the settings began with the seed, which is not read again", &[]);
        }
        self.begin()?;
        Ok(Arc::new(self))
    }

    /// Reads what is configured.
    fn begin(&mut self) -> Result<()> {
        self.trail.copy_to(super::copies::Copies::of(&self.env)?);
        self.found.incidents = super::incidents::Incidents::of(&self.env)?;
        let has_key = self.globals.get().auth.as_ref().is_some_and(|a| !a.paseto_secret.is_empty());
        if self.globals.is_saved() && has_key {
            self.reopen();
            // Nobody gets in before the first look.
            let _ = self.tend_blocks();
        } else {
            // The traffic does not wait for the dashboard to be set up.
            self.tell_left_out(&self.objects.load_files(&self.env)?);
        }
        if self.is_setup_required() {
            self.token = Mutex::new(Some(Token::issue(self.env.setup_token.as_deref(), &self.env.data_dir)?));
        }
        Ok(())
    }

    /// The variables of Gateon's that are set and that nobody reads.
    pub fn unread_variables(&self) -> Vec<&str> {
        let is_read = |name: &str| {
            let allowed = &self.env.secret_references;
            self.globals.refers_to(name) || allowed.iter().any(|one| one.strip_prefix("$env:").unwrap_or(one) == name)
        };
        self.env.start.unread.iter().map(String::as_str).filter(|name| !is_read(name)).collect()
    }

    /// The settings in force.
    pub fn config(&self) -> Arc<v1::GlobalConfig> {
        self.globals.get()
    }

    /// The environment the gateway was started in.
    pub fn env(&self) -> &Env {
        &self.env
    }

    fn reopen(&self) {
        let config = self.globals.get();
        let opened = Place::configured(config.auth.as_ref(), &self.env.data_dir)
            .and_then(|place| Db::open(&place))
            .and_then(|db| self.stand_in(db, config.auth.as_ref().map_or("", |a| &a.paseto_secret)));
        self.stand(opened.unwrap_or_else(|e| Standing::Down(e.message)));
    }

    fn tell_left_out(&self, left_out: &[String]) {
        left_out.iter().for_each(|why| self.log(Level::Error, "a configured object is left out", &[("why", why)]));
    }

    /// What there is once `db` is open.
    pub(super) fn stand_in(&self, db: Db, session_key: &str) -> Result<Standing> {
        self.tell_left_out(&self.objects.load(&Records::new(db.clone()), &self.env)?);
        let accounts = Accounts::new(db.clone(), session_key, self.env.password_checks)?;
        let (moved, lost) = accounts.settle_factors(self.env.start.previous_session_key.as_deref())?;
        if moved > 0 {
            self.log(Level::Info, "second factors were moved from the previous session key", &[("accounts", &moved)]);
        }
        if lost > 0 {
            self.log(
                Level::Error,
                "the session key was changed and these accounts cannot sign in: start once with the one before in \
                 GATEON_PREVIOUS_SESSION_KEY, or reset their second factors",
                &[("accounts", &lost)],
            );
        }
        Ok(Standing::Open(Arc::new(accounts), db))
    }

    pub(super) fn stand(&self, standing: Standing) {
        *self.standing.write().unwrap_or_else(PoisonError::into_inner) = standing;
    }

    /// The accounts, when they can be reached. Blocks when the database was
    /// down and is tried again.
    ///
    /// # Errors
    /// [`Code::UNAVAILABLE`].
    pub fn accounts(&self) -> Result<Arc<Accounts>> {
        if let Some(accounts) = self.accounts_now()? {
            return Ok(accounts);
        }
        {
            let mut tried = self.tried.lock().unwrap_or_else(PoisonError::into_inner);
            let is_due = tried.is_none_or(|at| at.elapsed() >= AGAIN);
            if is_due && self.accounts_now()?.is_none() {
                self.reopen();
                *tried = Some(Instant::now());
            }
        }
        match &*self.standing.read().unwrap_or_else(PoisonError::into_inner) {
            Standing::Open(accounts, _) => Ok(accounts.clone()),
            Standing::New => Err(down("the gateway has not been set up")),
            Standing::Down(_) => Err(down("the accounts database cannot be used; the gateway's log says why")),
        }
    }

    /// Where the configured objects are written.
    pub(super) fn records(&self) -> Result<Records> {
        self.database().map(Records::new)
    }

    /// Whether `token` is one the management API would take: then it is for
    /// nobody else.
    pub fn is_credential(&self, token: &str) -> bool {
        let is_session = || match &*self.standing.read().unwrap_or_else(PoisonError::into_inner) {
            Standing::Open(accounts, _) => accounts.is_session(token),
            _ => false,
        };
        super::tokens::is_api_token(token) || (token.starts_with("v4.") && is_session())
    }

    /// The database, when it can be reached.
    pub(super) fn database(&self) -> Result<Db> {
        self.accounts()?;
        match &*self.standing.read().unwrap_or_else(PoisonError::into_inner) {
            Standing::Open(_, db) => Ok(db.clone()),
            _ => Err(down("the database has gone")),
        }
    }

    /// What keeps people from signing in, if anything does.
    pub fn why_degraded(&self) -> Option<String> {
        match &*self.standing.read().unwrap_or_else(PoisonError::into_inner) {
            Standing::Down(why) => Some(format!("the accounts database: {why}")),
            _ => None,
        }
    }

    /// The accounts without waiting; `None` when the database was down.
    fn accounts_now(&self) -> Result<Option<Arc<Accounts>>> {
        match &*self.standing.read().unwrap_or_else(PoisonError::into_inner) {
            Standing::Open(accounts, _) => Ok(Some(accounts.clone())),
            Standing::New => Err(down("the gateway has not been set up")),
            Standing::Down(_) => Ok(None),
        }
    }

    /// Runs `work` where it may block. It runs to its end even when the
    /// caller has gone.
    ///
    /// # Errors
    /// Those of `work`.
    pub async fn run<T: Send + 'static>(self: &Arc<Self>, work: impl FnOnce(&Self) -> Result<T> + Send + 'static) -> Result<T> {
        let control = self.clone();
        let done = move || {
            let done = work(&control);
            // Here and not on a core that has traffic to serve.
            control.plan();
            done
        };
        kinetio::spawn_blocking(done).await
    }

    /// Whose session `token` is.
    ///
    /// # Errors
    /// [`fail::session`](crate::domain::fail::session), or
    /// [`Code::UNAVAILABLE`].
    pub async fn authenticate(self: &Arc<Self>, token: &str) -> Result<Session> {
        if let Some(accounts) = self.accounts_now()? {
            let (session, is_sure) = accounts.peek(token)?;
            if is_sure {
                return Ok(session);
            }
            return self.run(move |_| accounts.confirm(&session).map(|()| session)).await;
        }
        let token = token.to_owned();
        self.run(move |control| {
            let accounts = control.accounts()?;
            let (session, is_sure) = accounts.peek(&token)?;
            if is_sure { Ok(session) } else { accounts.confirm(&session).map(|()| session) }
        })
        .await
    }

    /// Spends one of the requests `ip` may send without a session, or says
    /// how long until there is another.
    ///
    /// # Errors
    /// The wait.
    pub fn spend(&self, ip: IpAddr) -> Result<(), Duration> {
        self.budget.take(ip, Instant::now())
    }
}
