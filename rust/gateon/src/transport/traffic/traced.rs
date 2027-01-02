// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Noting the requests that are traced. What a request pays for it is a copy
//! of what it said into memory that is used again and again.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use kinetio_http::Request;

use super::reply::Id;
use super::tab::Tab;
use super::{Traffic, caller, draft};
use crate::domain::audit;
use crate::domain::jot::Notes;
use crate::domain::sample::Sample;
use crate::domain::traced::{Delays, Traced};
use crate::usecase::{Plan, Served, Way};

/// How much is noted before it is handed over.
const FULL: usize = 256 * 1024;
/// How many pieces of memory are kept for the headers of answers.
const MOST_SPARE: usize = 64;

/// What one core has noted.
#[derive(Default)]
pub struct Notebook {
    notes: RefCell<Notes>,
    count: Cell<u64>,
    /// For the headers of answers.
    spare: RefCell<Vec<Vec<u8>>>,
    /// How many requests there were since one was traced.
    untraced: Cell<u32>,
}

impl Traffic {
    /// Begins with a request that may be traced. Of those that go well it is
    /// one in so many; one that does not is traced whenever any is.
    pub(super) fn may_trace(&self, plan: &Plan, tab: &mut Tab) {
        let Some(rate) = plan.one_traced_in else { return };
        let book = &self.notebook;
        let count = book.untraced.get() + 1;
        book.untraced.set(if count >= rate { 0 } else { count });
        let memory = book.spare.borrow_mut().pop().unwrap_or_default();
        tab.trace(count >= rate, Notes::again(memory));
        tab.samples = plan.sampled.map(|most| Rc::new(RefCell::new([Sample::new(most), Sample::new(most)])));
    }

    /// Notes one that is over, if it is traced.
    pub(super) fn trace(&self, (req, id): (&Request<'_>, Id<'_>), tab: &Tab, entry: Option<&Served>, way: Option<&Way>) {
        let Some((is_wanted, mut answered)) = tab.traced() else { return };
        let (book, answered) = (&self.notebook, answered.take());
        if is_wanted {
            let client = caller::address(req, &self.control);
            let took = tab.micros();
            let print = draft::print(req, &self.control);
            let header = |name: &str| super::first(req, name).unwrap_or_default();
            let traced = Traced {
                at: audit::now() - i64::try_from(took).unwrap_or(0),
                took,
                delays: delays(tab, took),
                status: tab.told(),
                reputation: 100.0 - self.control.threat(client),
                id: &id,
                client: &client,
                service: [way.map_or("", |way| &way.id), entry.map_or("", |entry| &entry.name)],
                method: req.method().as_str(),
                path: req.path(),
                host: header("host"),
                target: req.target(),
                agent: header("user-agent"),
                referer: header("referer"),
                print: &print,
                bodies: None,
            };
            let bodies = tab.samples.as_ref().map(|samples| samples.borrow());
            let traced = Traced { bodies: bodies.as_deref(), ..traced };
            let mut notes = book.notes.borrow_mut();
            traced.note(&mut notes, req.headers().iter().map(|header| (header.name, header.value)), &answered);
            book.count.set(book.count.get() + 1);
            let is_full = notes.len() >= FULL;
            drop(notes);
            if is_full {
                self.hand_traces_over();
            }
        }
        let mut spare = book.spare.borrow_mut();
        if spare.len() < MOST_SPARE {
            spare.push(answered);
        }
    }

    /// Hands over what was noted.
    pub(super) fn hand_traces_over(&self) {
        let mut notes = self.notebook.notes.borrow_mut();
        if notes.len() > 0 {
            *notes = Notes::again(self.control.hear_traces(notes.take(), self.notebook.count.take()));
        }
    }
}

/// How long it was where. It may have ended before it came to one of them.
fn delays(tab: &Tab, took: u64) -> Delays {
    let [chosen, entered, passed, answered] = tab.stops.each_ref().map(Cell::get);
    let between = |from: Option<u64>, to: Option<u64>| from.map_or(0, |from| to.unwrap_or(took).saturating_sub(from));
    Delays {
        entrypoint: chosen.unwrap_or(took),
        route: between(chosen, entered),
        middlewares: between(entered, passed) + between(answered, None),
        service: between(passed, answered),
    }
}
