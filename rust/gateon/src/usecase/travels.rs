// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether who signs in can be where they say, when the operator wants to
//! know: a token that is used in Jakarta and an hour later in Paris has two
//! owners.

use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use beerus::{Code, Error};

use super::accounts::now;
use super::control::Control;
use crate::data::places::Places as Map;
use crate::domain::bounded::Bounded;
use crate::domain::network::{client, is_inside};
use crate::domain::threat::{Finding, Outcome, Severity};
use crate::domain::travel::{Leap, Places, Point};

/// How many people are remembered.
const PEOPLE: usize = 20_000;

/// Somebody who signed in.
#[derive(Debug, Default)]
struct Person {
    places: Places,
    /// Where their last two addresses are, so that it is not looked up with
    /// every request.
    addresses: [Option<(IpAddr, Option<Point>)>; 2],
}

/// Who signed in, and from where.
#[derive(Debug)]
pub(super) struct Travels(Mutex<Bounded<String, Person>>);

impl Default for Travels {
    fn default() -> Self {
        Self(Mutex::new(Bounded::new(PEOPLE)))
    }
}

impl Travels {
    fn people(&self) -> MutexGuard<'_, Bounded<String, Person>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn known(&self, who: &String, ip: IpAddr) -> Option<Option<Point>> {
        self.people().get(who)?.addresses.iter().flatten().find(|(one, _)| *one == ip).map(|(_, point)| *point)
    }

    fn arrive(&self, who: String, (ip, point): (IpAddr, Option<Point>), at: i64) -> Result<(), Leap> {
        let mut people = self.people();
        let mut person = people.get(&who).map(std::mem::take).unwrap_or_default();
        if !person.addresses.iter().flatten().any(|(one, _)| *one == ip) {
            let [newest, _] = person.addresses;
            person.addresses = [Some((ip, point)), newest];
        }
        let arrived = point.map_or(Ok(()), |point| person.places.arrive(point, at));
        people.insert(who, person);
        arrived
    }
}

/// What a journey nobody can have made is like, for the operator.
pub fn described(leap: &Leap) -> String {
    let (distance, minutes) = (leap.distance, leap.seconds / 60);
    format!(
        "It is {distance:.0} km from where the same person was {minutes} minutes before, which is faster than anybody travels"
    )
}

impl Control {
    /// `who` has signed in from `ip`, or shows that they have.
    ///
    /// # Errors
    /// The journey, when nobody can have made it. Nothing is said where it is
    /// not known where an address is.
    pub fn arrive(&self, who: impl FnOnce() -> String, ip: IpAddr) -> Result<(), Leap> {
        self.arrive_at(who, ip, now())
    }

    /// Lets somebody into the dashboard who has shown both factors, if they can
    /// have come from where they were last.
    ///
    /// # Errors
    /// [`Code::FORBIDDEN`].
    pub fn let_in(&self, id: &str, ip: IpAddr) -> beerus::Result<()> {
        let Err(leap) = self.arrive(|| format!("gateon\n{id}"), ip) else { return Ok(()) };
        let finding = Finding {
            kind: "impossible_travel".into(),
            category: "access".into(),
            severity: Severity::High,
            score: 70.0,
            details: format!("A sign-in to the dashboard was refused. {}", described(&leap)),
            advice: "Change the password of the account if it was not its owner.".into(),
            outcome: Outcome::Blocked,
            ..Finding::default()
        };
        self.find_unusual(Some(ip), finding);
        let why = "nobody can have come so far since the last sign-in of this account; sign in from where that was, or later";
        Err(Error::new(Code::FORBIDDEN, why))
    }

    pub(super) fn arrive_at(&self, who: impl FnOnce() -> String, ip: IpAddr, at: i64) -> Result<(), Leap> {
        let config = self.config();
        let of = config.security_advanced.as_ref().and_then(|advanced| advanced.behavioral.as_ref());
        if !of.is_some_and(|of| of.enabled && of.enable_impossible_travel) || is_inside(ip) {
            return Ok(());
        }
        let (who, ip) = (who(), client(ip));
        let point = self.found.travels.known(&who, ip).unwrap_or_else(|| {
            let (path, _) = self.geoip(config.geoip.as_ref())?;
            let place = Map::open(&path)?.of(ip)?;
            // One that knows only countries has every address there.
            let is_known = place.latitude != 0.0 || place.longitude != 0.0;
            is_known.then_some(Point { latitude: place.latitude, longitude: place.longitude })
        });
        self.found.travels.arrive(who, (ip, point), at)
    }
}
