// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The configured objects: the database's, and a copy in memory that is what
//! traffic and lists read.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use beerus::{Error, Result};
use gateon_proto::{json, v1};
use kinetio_http::protobuf::Message;

use super::control::Control;
use crate::config::Env;
use crate::data::Records;
use crate::domain::{fail, objects, secret};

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
    /// Whether it can be put in force.
    ///
    /// # Errors
    /// Why not.
    fn check(&self) -> Result<()>;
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
    tls_options: Shelf<v1::TLSOption>,
    /// Held while one changes, so that memory and database change alike.
    changing: Mutex<()>,
}

impl Kept for v1::Route {
    const KIND: &str = "route";

    fn id(&self) -> &str {
        &self.id
    }

    fn set_id(&mut self, id: String) {
        self.id = id;
    }

    fn searched(&self) -> Vec<&str> {
        vec![&self.id, &self.name, &self.rule, &self.service_id]
    }

    fn check(&self) -> Result<()> {
        Ok(())
    }

    fn first(env: &Env) -> &Path {
        &env.routes_file
    }

    fn shelf(objects: &Objects) -> &Shelf<Self> {
        &objects.routes
    }
}

impl Kept for v1::TLSOption {
    const KIND: &str = "tls_option";

    fn id(&self) -> &str {
        &self.id
    }

    fn set_id(&mut self, id: String) {
        self.id = id;
    }

    fn searched(&self) -> Vec<&str> {
        vec![&self.id, &self.name, &self.min_tls_version]
    }

    fn check(&self) -> Result<()> {
        objects::check_tls_option(self)
    }

    fn first(env: &Env) -> &Path {
        &env.tls_options_file
    }

    fn shelf(objects: &Objects) -> &Shelf<Self> {
        &objects.tls_options
    }
}

/// The text is the gateway's own JSON, or an operator's: either way a file
/// that cannot be read whole is not read in part.
fn read<T: Kept>(file: &Path) -> Result<Vec<T>> {
    let refused = |why: String| fail::invalid(format!("{}: {why}", file.display()));
    let text = match std::fs::read(file) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(refused(e.to_string())),
    };
    let list: Vec<T> = json::decode_list(&text).map_err(|e| refused(e.to_string()))?;
    for (i, item) in list.iter().enumerate() {
        item.check().map_err(|e| refused(format!("{} {:?}: {}", T::KIND, item.id(), e.message)))?;
        if item.id().is_empty() || list.iter().skip(i + 1).any(|other| other.id() == item.id()) {
            return Err(refused(format!("{} {:?}: an id is required, and no two may share one", T::KIND, item.id())));
        }
    }
    Ok(list)
}

fn written<T: Kept>(item: &T) -> Result<String> {
    let body = json::encode_file(item).map_err(Error::internal)?;
    String::from_utf8(body).map_err(Error::internal)
}

impl Objects {
    /// Brings the database's objects into memory. A new database starts with
    /// those of the configuration files.
    ///
    /// # Errors
    /// When the database, or a file it is to start with, cannot be read.
    pub(super) fn load(&self, records: &Records, env: &Env) -> Result<()> {
        let _one_at_a_time = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.load_kind::<v1::Route>(records, env)?;
        self.load_kind::<v1::TLSOption>(records, env)
    }

    fn load_kind<T: Kept>(&self, records: &Records, env: &Env) -> Result<()> {
        if !records.has_begun(T::KIND)? {
            let first = read::<T>(T::first(env))?;
            let first = first.iter().map(|item| Ok((item.id().to_owned(), written(item)?))).collect::<Result<Vec<_>>>()?;
            if let Err(e) = records.begin(T::KIND, &first)
                && !records.has_begun(T::KIND)?
            {
                return Err(e);
            }
        }
        let mut shelf = BTreeMap::new();
        for body in records.all(T::KIND)? {
            let list: Vec<T> = json::decode_list(format!("[{body}]").as_bytes())
                .map_err(|e| Error::internal_msg(format!("a stored {} cannot be read: {e}", T::KIND)))?;
            shelf.extend(list.into_iter().map(|item| (item.id().to_owned(), Arc::new(item))));
        }
        *T::shelf(self).write().unwrap_or_else(PoisonError::into_inner) = Arc::new(shelf);
        Ok(())
    }

    fn all<T: Kept>(&self) -> Arc<BTreeMap<String, Arc<T>>> {
        T::shelf(self).read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn change<T: Kept>(&self, change: impl FnOnce(&mut BTreeMap<String, Arc<T>>)) {
        let mut shelf = T::shelf(self).write().unwrap_or_else(PoisonError::into_inner);
        change(Arc::make_mut(&mut shelf));
    }
}

impl Control {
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
    /// When it cannot be put in force, or not be written.
    pub fn save_object<T: Kept>(&self, mut item: T) -> Result<T> {
        item.check()?;
        if item.id().is_empty() {
            item.set_id(secret::identifier()?);
        }
        if item.id().len() > 255 || item.id().contains(|c: char| c == '/' || c.is_control()) {
            return Err(fail::invalid("an id has at most 255 bytes, with no slash and no control character"));
        }
        let _one_at_a_time = self.objects.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.records()?.put(T::KIND, item.id(), &written(&item)?)?;
        let kept = item.clone();
        self.objects.change(|shelf| drop(shelf.insert(item.id().to_owned(), Arc::new(item))));
        Ok(kept)
    }

    /// Removes an object; one that is not there is removed already.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn delete_object<T: Kept>(&self, id: &str) -> Result<()> {
        if id.is_empty() {
            return Err(fail::invalid("an id is required"));
        }
        let _one_at_a_time = self.objects.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.records()?.delete(T::KIND, id)?;
        self.objects.change::<T>(|shelf| drop(shelf.remove(id)));
        Ok(())
    }
}
