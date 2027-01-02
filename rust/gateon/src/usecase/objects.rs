// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The configured objects: the database's, and a copy in memory that is what
//! traffic and lists read.

use std::collections::{BTreeMap, HashSet};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use beerus::{Code, Error, Level, Result};
use gateon_proto::{json, v1};
use kinetio_http::protobuf::Message;

use super::control::Control;
use super::files::Files;
use super::guard;
use super::store::server;
use crate::config::{Env, Management};
use crate::data::{Marked, Records};
use crate::domain::policy::Host;
use crate::domain::{entrypoint, fail, objects, secret, service};

/// A kind of object.
pub trait Kept: Message + Default + Clone + Send + Sync + 'static {
    /// Its name in the database.
    const KIND: &str;
    /// What names one.
    fn id(&self) -> &str;
    /// Names it.
    fn set_id(&mut self, id: String);
    /// The fields a search looks in.
    fn searched(&self) -> Vec<&str>;
    /// Fills in what follows from the rest, and refuses what could not be
    /// carried out as it is written.
    ///
    /// # Errors
    /// Why not.
    fn check(&mut self) -> Result<()>;
    /// Judges it among the others, when somebody saves it.
    ///
    /// # Errors
    /// Why it has no place there, or is not theirs to save.
    fn admit(&mut self, _: &Around<'_>) -> Result<()> {
        Ok(())
    }
    /// The routes that have to change when the one of this id goes.
    fn left_behind(_: &Objects, _: &str) -> Vec<v1::Route> {
        Vec::new()
    }
    /// The file a new database takes its first ones from.
    fn first(env: &Env) -> &Path;
    /// Where they are in memory.
    fn shelf(objects: &Objects) -> &Shelf<Self>;
}

/// The objects of a kind, by id.
pub type Shelf<T> = RwLock<Arc<BTreeMap<String, Arc<T>>>>;

/// Every object there is.
#[derive(Debug, Default)]
pub struct Objects {
    routes: Shelf<v1::Route>,
    services: Shelf<v1::Service>,
    entrypoints: Shelf<v1::EntryPoint>,
    middlewares: Shelf<v1::Middleware>,
    tls_options: Shelf<v1::TLSOption>,
    /// Held while one changes, so that memory and database change alike.
    changing: Mutex<()>,
    /// How often any of them has changed.
    changes: AtomicU64,
    /// The database's mark of the last change that is in memory.
    version: Mutex<Option<String>>,
}

/// What an object is saved into.
pub struct Around<'a> {
    /// The others.
    pub objects: &'a Objects,
    /// Whether an administrator saves it.
    pub is_admin: bool,
    /// Where the management listener is.
    pub management: SocketAddr,
    /// Whether the operator lets backends have link-local addresses.
    pub may_be_link_local: bool,
    /// What the gateway has that a middleware may need.
    pub host: Host<'a>,
    /// The certificate files.
    pub files: Files<'a>,
}

/// What is the same for every kind.
macro_rules! kept {
    ($kind:literal, $shelf:ident, [$($field:ident),+]) => {
        const KIND: &str = $kind;

        fn id(&self) -> &str {
            &self.id
        }

        fn set_id(&mut self, id: String) {
            self.id = id;
        }

        fn searched(&self) -> Vec<&str> {
            vec![&self.id, &self.name, $(&self.$field),+]
        }

        fn first(env: &Env) -> &Path {
            &env.files.$shelf
        }

        fn shelf(objects: &Objects) -> &Shelf<Self> {
            &objects.$shelf
        }
    };
}

impl Kept for v1::Route {
    kept!("route", routes, [rule, service_id]);

    fn check(&mut self) -> Result<()> {
        objects::check_route(self)
    }

    fn admit(&mut self, around: &Around<'_>) -> Result<()> {
        guard::route(self, around)
    }
}

impl Kept for v1::Service {
    kept!("service", services, [backend_type, discovery_url]);

    fn check(&mut self) -> Result<()> {
        service::check(self)
    }

    fn admit(&mut self, around: &Around<'_>) -> Result<()> {
        guard::service(self, around)
    }

    fn left_behind(objects: &Objects, id: &str) -> Vec<v1::Route> {
        let mut routes = objects.routes_with(|route| route.service_id == id);
        routes.iter_mut().for_each(|route| route.service_id.clear());
        routes
    }
}

impl Kept for v1::EntryPoint {
    kept!("entrypoint", entrypoints, [address]);

    fn check(&mut self) -> Result<()> {
        entrypoint::settle(self)
    }

    // A route that names a deleted entrypoint keeps the name: one that names
    // none is served on every entrypoint there is.
    fn admit(&mut self, around: &Around<'_>) -> Result<()> {
        guard::entrypoint(self, around)
    }
}

impl Kept for v1::Middleware {
    kept!("middleware", middlewares, [r#type]);

    fn check(&mut self) -> Result<()> {
        objects::check_middleware(self)
    }

    fn admit(&mut self, around: &Around<'_>) -> Result<()> {
        guard::middleware(self, around)
    }

    fn left_behind(objects: &Objects, id: &str) -> Vec<v1::Route> {
        let mut routes = objects.routes_with(|route| route.middlewares.iter().any(|m| m == id));
        routes.iter_mut().for_each(|route| route.middlewares.retain(|m| m != id));
        routes
    }
}

impl Kept for v1::TLSOption {
    kept!("tls_option", tls_options, [min_tls_version]);

    fn check(&mut self) -> Result<()> {
        objects::check_tls_option(self)
    }
}

/// The text is the gateway's own JSON, or an operator's: either way a file
/// that cannot be read whole is not read in part.
/// One that cannot be carried out is left out, and `told` is why: the others
/// are served all the same, and a route that needs it is not served without
/// it.
fn read<T: Kept>(file: &Path, told: &mut Vec<String>) -> Result<Vec<T>> {
    let refused = |why: String| fail::invalid(format!("{}: {why}", file.display()));
    let text = match std::fs::read(file) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(refused(e.to_string())),
    };
    let mut list: Vec<T> = json::decode_list(&text).map_err(|e| refused(e.to_string()))?;
    let mut ids = HashSet::with_capacity(list.len());
    for item in &list {
        if item.id().is_empty() || !ids.insert(item.id().to_owned()) {
            return Err(refused(format!("{} {:?}: an id is required, and no two may share one", T::KIND, item.id())));
        }
    }
    list.retain_mut(|item| {
        let checked = item.check();
        told.extend(checked.as_ref().err().map(|e| format!("{}: {} {:?}: {}", file.display(), T::KIND, item.id(), e.message)));
        checked.is_ok()
    });
    Ok(list)
}

fn written<T: Kept>(item: &T) -> Result<String> {
    let body = json::encode_file(item).map_err(Error::internal)?;
    String::from_utf8(body).map_err(Error::internal)
}

fn stored<T: Kept>(records: &Records, env: &Env, told: &mut Vec<String>) -> Result<Vec<T>> {
    if !records.has_begun(T::KIND)? {
        let first = read::<T>(T::first(env), told)?;
        let first = first.iter().map(|item| Ok((item.id().to_owned(), written(item)?))).collect::<Result<Vec<_>>>()?;
        if let Err(e) = records.begin(T::KIND, &first)
            && !records.has_begun(T::KIND)?
        {
            return Err(e);
        }
    }
    let mut items = Vec::new();
    for body in records.all(T::KIND)? {
        let list: Vec<T> = json::decode_list(format!("[{body}]").as_bytes())
            .map_err(|e| Error::internal_msg(format!("a stored {} cannot be read: {e}", T::KIND)))?;
        items.extend(list);
    }
    Ok(items)
}

impl Objects {
    /// Brings the database's objects into memory. A new database starts with
    /// those of the configuration files. Answers what of them was left out.
    ///
    /// # Errors
    /// When the database, or a file it is to start with, cannot be read.
    pub(super) fn load(&self, records: &Records, env: &Env) -> Result<Vec<String>> {
        self.fill(Some(records), env)
    }

    /// Brings the objects of the configuration files into memory, while
    /// there is no database.
    ///
    /// # Errors
    /// When one cannot be read.
    pub(super) fn load_files(&self, env: &Env) -> Result<Vec<String>> {
        self.fill(None, env)
    }

    fn fill(&self, records: Option<&Records>, env: &Env) -> Result<Vec<String>> {
        let _one_at_a_time = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut told = Vec::new();
        // Read before the objects, it is never newer than they are.
        let version = records.map(Records::version).transpose()?.flatten();
        self.fill_kind::<v1::Route>(records, env, &mut told)?;
        self.fill_kind::<v1::Service>(records, env, &mut told)?;
        self.fill_kind::<v1::EntryPoint>(records, env, &mut told)?;
        self.fill_kind::<v1::Middleware>(records, env, &mut told)?;
        self.fill_kind::<v1::TLSOption>(records, env, &mut told)?;
        *self.version.lock().unwrap_or_else(PoisonError::into_inner) = version;
        Ok(told)
    }

    fn fill_kind<T: Kept>(&self, records: Option<&Records>, env: &Env, told: &mut Vec<String>) -> Result<()> {
        let items = match records {
            Some(records) => stored::<T>(records, env, told)?,
            None => read::<T>(T::first(env), told)?,
        };
        let shelf = items.into_iter().map(|item| (item.id().to_owned(), Arc::new(item))).collect();
        *T::shelf(self).write().unwrap_or_else(PoisonError::into_inner) = Arc::new(shelf);
        self.touch();
        Ok(())
    }

    /// This gateway has changed something. What others have changed before
    /// that, and is not in memory yet, is read all the same.
    fn marked(&self, (before, now): Marked) {
        let mut version = self.version.lock().unwrap_or_else(PoisonError::into_inner);
        if *version == before {
            *version = Some(now);
        }
    }

    /// The objects of a kind.
    pub fn all<T: Kept>(&self) -> Arc<BTreeMap<String, Arc<T>>> {
        T::shelf(self).read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Copies of the routes that are so.
    pub fn routes_with(&self, is_so: impl Fn(&v1::Route) -> bool) -> Vec<v1::Route> {
        self.all::<v1::Route>().values().filter(|route| is_so(route)).map(|route| v1::Route::clone(route)).collect()
    }

    /// The same objects, to try a change on that nobody else sees.
    pub(super) fn scratch(&self) -> Self {
        fn same<T: Kept>(of: &Objects) -> Shelf<T> {
            RwLock::new(of.all::<T>())
        }
        Self {
            routes: same(self),
            services: same(self),
            entrypoints: same(self),
            middlewares: same(self),
            tls_options: same(self),
            changing: Mutex::default(),
            changes: AtomicU64::default(),
            version: Mutex::default(),
        }
    }

    /// Puts one in memory only.
    pub(super) fn hold<T: Kept>(&self, item: T) {
        self.change(|shelf| drop(shelf.insert(item.id().to_owned(), Arc::new(item))));
    }

    fn change<T: Kept>(&self, change: impl FnOnce(&mut BTreeMap<String, Arc<T>>)) {
        let mut shelf = T::shelf(self).write().unwrap_or_else(PoisonError::into_inner);
        change(Arc::make_mut(&mut shelf));
        self.touch();
    }

    /// How often anything has changed. Read before the objects, it is never
    /// newer than they are.
    pub(super) fn changes(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }

    /// Says that something they depend on has changed.
    pub(super) fn touch(&self) {
        self.changes.fetch_add(1, Ordering::Release);
    }
}

impl Control {
    /// Something in the database has changed that is no object, and traffic
    /// is served by: here at once, and elsewhere once it is seen there.
    ///
    /// # Errors
    /// When the others cannot be told.
    pub(super) fn has_changed(&self) -> Result<()> {
        self.objects.touch();
        self.objects.marked(self.records()?.mark()?);
        Ok(())
    }

    /// Reads the objects when another gateway on the database has changed
    /// something.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn tend_objects(&self) -> Result<()> {
        let records = self.records()?;
        let version = records.version()?;
        if *self.objects.version.lock().unwrap_or_else(PoisonError::into_inner) == version {
            return Ok(());
        }
        self.log(Level::Info, "another gateway has changed the configuration, which is read again", &[]);
        self.objects.load(&records, &self.env)?;
        Ok(())
    }

    /// The objects of a kind that hold `search` and pass `filter`, by id,
    /// and how many there are on all pages.
    pub fn objects<T: Kept>(&self, page: i32, size: i32, search: &str, filter: impl Fn(&T) -> bool) -> (Vec<T>, i32) {
        let search = search.to_lowercase();
        let all = self.objects.all::<T>();
        let is_found = |item: &T| search.is_empty() || item.searched().iter().any(|field| field.to_lowercase().contains(&search));
        let found: Vec<&Arc<T>> = all.values().filter(|item| is_found(item) && filter(item)).collect();
        let total = i32::try_from(found.len()).unwrap_or(i32::MAX);
        let size = usize::try_from(size).ok().filter(|size| *size > 0).unwrap_or(usize::MAX);
        let skipped = usize::try_from(page).unwrap_or(0).saturating_mul(size);
        (found.into_iter().skip(skipped).take(size).map(|item| T::clone(item)).collect(), total)
    }

    /// Keeps an object, in place of the one with its id. One without an id
    /// gets one.
    ///
    /// # Errors
    /// When it cannot be put in force, is not theirs to save, or not be
    /// written.
    pub fn save_object<T: Kept>(&self, item: T, is_admin: bool) -> Result<T> {
        let _one_at_a_time = self.objects.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.keep(item, is_admin)
    }

    /// Changes the object `id` with nobody else changing it meanwhile.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`]; those of `change`; as
    /// [`Control::save_object`].
    pub(super) fn edit_object<T: Kept>(&self, id: &str, is_admin: bool, change: impl FnOnce(&mut T) -> Result<()>) -> Result<T> {
        let _one_at_a_time = self.objects.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let held = self.objects.all::<T>().get(id).cloned();
        let held = held.ok_or_else(|| Error::new(Code::NOT_FOUND, format!("there is no {} {id:?}", T::KIND)))?;
        let mut item = T::clone(&held);
        change(&mut item)?;
        self.keep(item, is_admin)
    }

    /// Has the object `id`, or a new one, be what `change` makes of it.
    /// Answers with whether that is anything else than it was.
    ///
    /// # Errors
    /// As [`Control::save_object`].
    pub(super) fn keep_object<T>(&self, id: &str, is_admin: bool, change: impl FnOnce(T) -> T) -> Result<bool>
    where
        T: Kept + Default + PartialEq,
    {
        let _one_at_a_time = self.objects.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let held = self.objects.all::<T>().get(id).map(|held| T::clone(held));
        let wanted = change(held.clone().unwrap_or_default());
        if held.as_ref() == Some(&wanted) {
            return Ok(false);
        }
        self.keep(wanted, is_admin).map(|_| true)
    }

    fn keep<T: Kept>(&self, item: T, is_admin: bool) -> Result<T> {
        let item = self.judged(&self.objects, item, is_admin)?;
        self.objects.marked(self.records()?.put(T::KIND, item.id(), &written(&item)?)?);
        self.objects.hold(item.clone());
        Ok(item)
    }

    /// Where routes write what their firewalls found.
    pub(super) fn firewall_logs(&self) -> PathBuf {
        self.env().data_dir.join("audit").join("waf")
    }

    /// What this gateway has that a middleware may need.
    pub(super) fn host<'a>(&'a self, config: &v1::GlobalConfig, audit: &'a Path) -> Host<'a> {
        fn is_set(name: &str) -> bool {
            std::env::var_os(name).is_some_and(|value| !value.is_empty())
        }
        let waf = config.waf.as_ref();
        Host {
            has_redis: server(config.redis.as_ref(), &self.env().redis).is_ok_and(|server| server.is_some()),
            trusts_cloudflare: self.env().trust_cloudflare || waf.is_some_and(|waf| waf.trust_cloudflare_headers),
            has_scanner: waf
                .is_some_and(|w| !w.clamav_addr.is_empty() || w.clamav.as_ref().is_some_and(|c| !c.clamav_addr.is_empty())),
            has_variable: &is_set,
            references: &self.env().secret_references,
            audit,
        }
    }

    /// The object as it would be kept among these.
    ///
    /// # Errors
    /// When it would not be.
    pub(super) fn judged<T: Kept>(&self, objects: &Objects, mut item: T, is_admin: bool) -> Result<T> {
        let (env, config) = (self.env(), self.config());
        let management = Management::of(env, config.management.as_ref())?.addr;
        let audit = self.firewall_logs();
        // First what it takes its stored secrets from, then the whole.
        item.admit(&Around {
            objects,
            is_admin,
            management,
            may_be_link_local: env.link_local_targets,
            host: self.host(&config, &audit),
            files: Files::of(env),
        })?;
        item.check()?;
        if item.id().is_empty() {
            item.set_id(secret::identifier()?);
        }
        if item.id().len() > 255 || item.id().contains(|c: char| c == '/' || c.is_control()) {
            return Err(fail::invalid("an id has at most 255 bytes, with no slash and no control character"));
        }
        Ok(item)
    }

    /// Removes an object, and takes its name off the routes that have it;
    /// all or nothing. One that is not there is removed already.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn delete_object<T: Kept>(&self, id: &str) -> Result<()> {
        if id.is_empty() {
            return Err(fail::invalid("an id is required"));
        }
        let _one_at_a_time = self.objects.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let routes = T::left_behind(&self.objects, id);
        let bodies = routes.iter().map(|route| Ok((route.id.clone(), written(route)?))).collect::<Result<Vec<_>>>()?;
        self.objects.marked(self.records()?.delete(T::KIND, id, v1::Route::KIND, &bodies)?.1);
        self.objects.change::<v1::Route>(|shelf| shelf.extend(routes.into_iter().map(|r| (r.id.clone(), Arc::new(r)))));
        self.objects.change::<T>(|shelf| drop(shelf.remove(id)));
        Ok(())
    }
}
