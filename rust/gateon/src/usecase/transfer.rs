// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The configured objects as one file, out and in again.

use std::collections::HashSet;

use beerus::Result;
use gateon_proto::v1;

use super::control::Control;
use super::objects::{Kept, Objects};
use crate::domain::{fail, withheld};

/// What such a file has in it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bundle {
    /// Services.
    pub services: Vec<v1::Service>,
    /// Entrypoints.
    pub entry_points: Vec<v1::EntryPoint>,
    /// Middlewares.
    pub middlewares: Vec<v1::Middleware>,
    /// Routes.
    pub routes: Vec<v1::Route>,
}

/// What an import did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Imported {
    /// How many services were saved.
    pub services: usize,
    /// How many entrypoints.
    pub entry_points: usize,
    /// How many middlewares.
    pub middlewares: usize,
    /// How many routes.
    pub routes: usize,
    /// What was not saved, and why.
    pub refused: Vec<String>,
}

impl Imported {
    /// Whether it changed something, or had nothing to refuse.
    pub fn is_success(&self) -> bool {
        self.refused.is_empty() || self.services + self.entry_points + self.middlewares + self.routes > 0
    }
}

/// Saves what it can of a list, and says why not of the rest.
fn each<T: Kept>(items: Vec<T>, refused: &mut Vec<String>, save: impl Fn(T) -> Result<()>) -> usize {
    let mut seen = HashSet::new();
    let mut saved = 0;
    for item in items {
        let id = item.id().to_owned();
        // Without an id, the same file in twice would make two of it.
        let done = if id.is_empty() {
            Err(fail::invalid("missing id"))
        } else if !seen.insert(id.clone()) {
            Err(fail::invalid("the file has another one of this id"))
        } else {
            save(item)
        };
        match done {
            Ok(()) => saved += 1,
            Err(e) => refused.push(format!("{} {id}: {}", T::KIND, e.message)),
        }
    }
    saved
}

impl Control {
    /// Every object there is, without its secrets.
    pub fn export(&self, can_write: bool) -> Bundle {
        fn all<T: Kept>(objects: &Objects) -> Vec<T> {
            objects.all::<T>().values().map(|item| T::clone(item)).collect()
        }
        let middlewares = all::<v1::Middleware>(&self.objects).into_iter().map(|m| withheld::mask(m, can_write)).collect();
        Bundle { services: all(&self.objects), entry_points: all(&self.objects), middlewares, routes: all(&self.objects) }
    }

    /// Saves each object of a file as if it had been saved by itself, in an
    /// order in which each finds what it names. What is refused does not
    /// stop the rest.
    pub fn import(&self, bundle: Bundle, is_admin: bool) -> Imported {
        let mut refused = Vec::new();
        Imported {
            services: each(bundle.services, &mut refused, |item| self.save_object(item, is_admin).map(drop)),
            entry_points: each(bundle.entry_points, &mut refused, |item| self.save_object(item, is_admin).map(drop)),
            middlewares: each(bundle.middlewares, &mut refused, |item| self.save_object(item, is_admin).map(drop)),
            routes: each(bundle.routes, &mut refused, |item| self.save_object(item, is_admin).map(drop)),
            refused,
        }
    }

    /// What [`import`](Self::import) would do, with nothing saved.
    pub fn rehearse(&self, bundle: Bundle, is_admin: bool) -> Imported {
        fn hold<T: Kept>(control: &Control, scratch: &Objects, item: T, is_admin: bool) -> Result<()> {
            control.judged(scratch, item, is_admin).map(|item| scratch.hold(item))
        }
        let scratch = &self.objects.scratch();
        let mut refused = Vec::new();
        Imported {
            services: each(bundle.services, &mut refused, |item| hold(self, scratch, item, is_admin)),
            entry_points: each(bundle.entry_points, &mut refused, |item| hold(self, scratch, item, is_admin)),
            middlewares: each(bundle.middlewares, &mut refused, |item| hold(self, scratch, item, is_admin)),
            routes: each(bundle.routes, &mut refused, |item| hold(self, scratch, item, is_admin)),
            refused,
        }
    }

    /// Splits a file into what is new and what would replace something.
    pub fn preview(&self, bundle: Bundle) -> (Bundle, Bundle) {
        let objects = &self.objects;
        fn split<T: Kept>(items: Vec<T>, objects: &Objects) -> (Vec<T>, Vec<T>) {
            let stored = objects.all::<T>();
            items.into_iter().partition(|item| !stored.contains_key(item.id()))
        }
        // What was sent is shown, and may have new secrets in it.
        let middlewares = bundle.middlewares.into_iter().map(|m| withheld::mask(m, true)).collect();
        let (services, entry_points) = (split(bundle.services, objects), split(bundle.entry_points, objects));
        let (middlewares, routes) = (split(middlewares, objects), split(bundle.routes, objects));
        let of = |services, entry_points, middlewares, routes| Bundle { services, entry_points, middlewares, routes };
        (of(services.0, entry_points.0, middlewares.0, routes.0), of(services.1, entry_points.1, middlewares.1, routes.1))
    }
}
