// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Canary releases: the traffic of a service moves to other targets while
//! it goes well, and back when it does not.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use beerus::{Code, Error, Result};
use data_encoding::HEXLOWER;
use gateon_proto::v1::{Service, StartCanaryRequest};
use kinetio_http::json::ToJson;

use super::control::Control;
use super::trail::Note;
use crate::domain::canary::{Plan, Served};
use crate::domain::fail::{BUSY, invalid};
use crate::domain::{audit, secret};

/// How many run at once, and how many events are kept.
const MOST: (usize, usize) = (32, 100);

/// Something that happened to where traffic goes.
#[derive(Clone, Debug, PartialEq, ToJson)]
pub struct Event {
    /// To what.
    pub target: String,
    /// `OPEN` when traffic was taken away from it.
    pub state: &'static str,
    /// Why.
    pub reason: String,
    /// When.
    pub timestamp: String,
}

#[derive(Clone, Debug)]
struct Rollout {
    plan: Plan,
    done: u32,
    /// When the last step was taken, and what had been served then.
    at: Instant,
    before: Served,
}

/// Those that run.
#[derive(Debug, Default)]
pub(super) struct Canaries {
    all: Mutex<(Vec<Rollout>, VecDeque<Event>)>,
}

impl Canaries {
    fn with<T>(&self, of: impl FnOnce(&mut Vec<Rollout>, &mut VecDeque<Event>) -> T) -> T {
        let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
        let (running, events) = &mut *all;
        of(running, events)
    }
}

/// How a step went.
enum Went {
    /// There are more.
    On(Rollout),
    /// It is over, and this is to be said of it; whether it was put back.
    Over(String, bool),
}

impl Control {
    /// What was done to where traffic goes, latest last.
    pub fn traffic_events(&self) -> Vec<Event> {
        self.canaries.with(|_, events| events.iter().cloned().collect())
    }

    fn served(&self, service: &str) -> Served {
        let plan = self.plan();
        let mut served = Served::default();
        for backend in plan.pool(service).iter().flat_map(|pool| &pool.backends) {
            served.requests += backend.requests.load(Ordering::Relaxed);
            served.errors += backend.errors.load(Ordering::Relaxed);
            // The slowest speaks for all of them.
            served.p99_ms = served.p99_ms.max(backend.times.within(0.99).as_secs_f64() * 1e3);
        }
        served
    }

    /// Begins to move a service's traffic, and answers with a name for it.
    ///
    /// # Errors
    /// When it would move none, or the service's traffic is being moved.
    pub fn start_canary(&self, asked: &StartCanaryRequest, note: Note) -> Result<String> {
        let id = &asked.service_id;
        let service = self.objects.all::<Service>().get(id).cloned();
        let service = service.ok_or_else(|| invalid(format!("canary cannot run: there is no service {id:?}")))?;
        let plan = Plan::of(&service, asked)?;
        let details = format!("{id}: the traffic moves in {} steps, one every {} s", plan.steps, plan.every.as_secs());
        let rollout = Rollout { plan, done: 0, at: Instant::now(), before: self.served(id) };
        self.canaries.with(|running, _| {
            if running.len() >= MOST.0 || running.iter().any(|one| one.plan.service == *id) {
                return Err(Error::new(*BUSY, format!("the traffic of service {id:?} is being moved already, or too much is")));
            }
            running.push(rollout);
            Ok(())
        })?;
        self.note(Note { details, ..note });
        Ok(HEXLOWER.encode(&secret::random::<16>()?))
    }

    /// Takes the next step of `one`.
    fn take_step(&self, one: Rollout, now: Instant) -> Went {
        let Rollout { plan, done, before, .. } = one;
        let service = &plan.service;
        let served = self.served(service);
        let breach = plan.breach(before, served);
        let next = if breach.is_some() { 0 } else { done + 1 };
        let changed = self.edit_object::<Service>(service, true, |service| {
            if !plan.is_held(service, done) {
                return Err(Error::new(Code::CONFLICT, "somebody else changed the weights"));
            }
            plan.apply(&mut service.weighted_targets, next);
            Ok(())
        });
        match (changed, breach) {
            (Ok(_), None) if next < plan.steps => Went::On(Rollout { plan, done: next, at: now, before: served }),
            (Ok(_), None) => Went::Over(format!("all of the traffic of {service} that was to move has moved"), false),
            (Ok(_), Some(why)) => Went::Over(format!("canary rolled back: {why}"), true),
            (Err(e), None) => Went::Over(format!("canary of {service} stopped after {done} steps: {}", e.message), true),
            (Err(e), Some(why)) => {
                Went::Over(format!("canary not rolled back though {why}: {}; set the weights by hand", e.message), true)
            }
        }
    }

    /// Takes the steps that are due, and answers with what ended.
    pub fn tend_canaries(&self, now: Instant) -> Vec<(String, bool)> {
        let is_due = |one: &&Rollout| now.saturating_duration_since(one.at) >= one.plan.every;
        // They stay where others see that they run.
        let due: Vec<_> = self.canaries.with(|running, _| running.iter().filter(is_due).cloned().collect());
        let mut told = Vec::new();
        for one in due {
            let service = one.plan.service.clone();
            let went = self.take_step(one, now);
            self.canaries.with(|running, events| {
                let at = running.iter().position(|one| one.plan.service == service);
                match went {
                    Went::On(next) => {
                        if let Some(one) = at.and_then(|at| running.get_mut(at)) {
                            *one = next;
                        }
                    }
                    Went::Over(reason, is_bad) => {
                        at.map(|at| running.swap_remove(at));
                        if is_bad {
                            let (target, timestamp) = (format!("service {service} (canary)"), audit::written(audit::now()));
                            events.push_back(Event { target, state: "OPEN", reason: reason.clone(), timestamp });
                            events.drain(..events.len().saturating_sub(MOST.1));
                        }
                        told.push((reason, is_bad));
                    }
                }
            });
        }
        told
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::domain::canary::tests::{asked, service};
    use crate::scratch;
    use crate::usecase::object_tests::started;

    fn note() -> Note {
        let details = String::new();
        Note { who: "root".into(), ip: IpAddr::V4(Ipv4Addr::LOCALHOST), action: "canary", resource: "service", details }
    }

    fn weights(control: &Control) -> Vec<i32> {
        let held = control.objects.all::<Service>();
        held.get("s").map(|s| s.weighted_targets.iter().map(|t| t.weight).collect()).unwrap_or_default()
    }

    fn serve(control: &Arc<Control>, requests: u64, errors: u64) {
        for backend in control.plan().pool("s").iter().filter_map(|pool| pool.backends.first()) {
            backend.requests.store(requests, Ordering::Relaxed);
            backend.errors.store(errors, Ordering::Relaxed);
        }
    }

    #[test]
    fn traffic_moves_while_it_goes_well_and_back_when_not() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let control = started(&dir)?;
        assert!(control.start_canary(&asked(), note()).is_err_and(|e| e.code == Code::INVALID));
        control.save_object(service(), true)?;
        let after = |steps: u32| Instant::now() + Duration::from_secs(21) * steps;
        assert_eq!(control.start_canary(&asked(), note())?.len(), 32);
        assert!(control.start_canary(&asked(), note()).is_err_and(|e| e.code == *BUSY));
        assert!(control.tend_canaries(Instant::now()).is_empty());
        assert_eq!(weights(&control), [100, 0, 7]);
        for (step, expected) in [(1, [67, 33, 7]), (2, [34, 66, 7])] {
            assert!(control.tend_canaries(after(step)).is_empty());
            assert_eq!(weights(&control), expected);
        }
        assert!(matches!(&control.tend_canaries(after(3))[..], [(_, false)]));
        assert!(weights(&control) == [0, 100, 7] && control.traffic_events().is_empty());

        control.save_object(service(), true)?;
        control.start_canary(&asked(), note())?;
        serve(&control, 1000, 0);
        assert!(control.tend_canaries(after(1)).is_empty());
        // What an operator changes meanwhile is not put back with the rest.
        control.edit_object::<Service>("s", true, |s| {
            s.health_check_path = "/new".into();
            Ok(())
        })?;
        serve(&control, 1010, 9);
        assert!(matches!(&control.tend_canaries(after(2))[..], [(why, true)] if why.contains("rolled back: 90.0%")));
        assert_eq!(weights(&control), [100, 0, 7]);
        assert_eq!(control.objects.all::<Service>().get("s").map(|s| s.health_check_path.clone()), Some("/new".into()));
        assert!(matches!(&control.traffic_events()[..], [one] if one.target == "service s (canary)"));
        Ok(())
    }

    #[test]
    fn weights_somebody_sets_meanwhile_stay() -> Result<()> {
        let dir = scratch::Dir::new()?;
        let control = started(&dir)?;
        control.save_object(service(), true)?;
        control.start_canary(&asked(), note())?;
        control.edit_object::<Service>("s", true, |s| {
            s.weighted_targets.iter_mut().for_each(|t| t.weight = 50);
            Ok(())
        })?;
        let told = control.tend_canaries(Instant::now() + Duration::from_secs(21));
        assert!(matches!(&told[..], [(why, true)] if why.contains("somebody else")), "{told:?}");
        assert_eq!(weights(&control), [50, 50, 50]);
        Ok(())
    }
}
