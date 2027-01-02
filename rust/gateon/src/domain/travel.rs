// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether somebody can have come from where they were last.

/// How long a place counts as one that somebody is at, in seconds: 30 days.
const KEPT: i64 = 30 * 86_400;
/// How many places somebody has.
const PLACES: usize = 8;
/// How far off a database may be, in kilometres. What is nearer is one place.
const NEAR: f64 = 100.0;
/// As fast as an airliner, in kilometres an hour.
const FAST: f64 = 1_000.0;
/// The Earth's radius, in kilometres.
const EARTH: f64 = 6_371.0;

/// A point on the map.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point {
    /// Degrees north.
    pub latitude: f64,
    /// Degrees east.
    pub longitude: f64,
}

impl Point {
    /// How far it is to another, in kilometres.
    pub fn to(&self, other: &Self) -> f64 {
        let [from, to] = [self, other].map(|one| one.latitude.to_radians());
        let (north, east) = ((to - from) / 2.0, (other.longitude - self.longitude).to_radians() / 2.0);
        let share = north.sin().powi(2) + from.cos() * to.cos() * east.sin().powi(2);
        2.0 * EARTH * share.clamp(0.0, 1.0).sqrt().asin()
    }
}

/// A journey nobody can have made.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Leap {
    /// How far it is, in kilometres.
    pub distance: f64,
    /// How long it was since they were there, in seconds.
    pub seconds: i64,
}

/// Where somebody has been. A place they came to in time is one of theirs:
/// who works from home and through an office's gateway is at two places at
/// once, and that is no journey.
#[derive(Clone, Debug, Default)]
pub struct Places(Vec<(Point, i64)>);

impl Places {
    /// They are at `here` at `at`, in seconds. A place that they cannot have
    /// come to is not kept.
    ///
    /// # Errors
    /// The journey, when nobody can have made it.
    pub fn arrive(&mut self, here: Point, at: i64) -> Result<(), Leap> {
        self.0.retain(|(_, last)| at.saturating_sub(*last) <= KEPT);
        if let Some((_, last)) = self.0.iter_mut().find(|(point, _)| point.to(&here) <= NEAR) {
            *last = at.max(*last);
            return Ok(());
        }
        if let Some((point, last)) = self.0.iter().max_by_key(|(_, last)| *last) {
            let (distance, seconds) = (point.to(&here), at.saturating_sub(*last).max(0));
            #[expect(clippy::cast_precision_loss, reason = "it is no more than 30 days")]
            if distance > FAST * seconds as f64 / 3_600.0 {
                return Err(Leap { distance, seconds });
            }
        }
        if self.0.len() >= PLACES
            && let Some(oldest) = self.0.iter().enumerate().min_by_key(|(_, (_, last))| *last).map(|(at, _)| at)
        {
            self.0.swap_remove(oldest);
        }
        self.0.push((here, at));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JAKARTA: Point = Point { latitude: -6.2, longitude: 106.8 };
    const BANDUNG: Point = Point { latitude: -6.9, longitude: 107.6 };
    const PARIS: Point = Point { latitude: 48.9, longitude: 2.4 };
    const HOUR: i64 = 3_600;

    #[test]
    fn nobody_is_in_paris_an_hour_after_jakarta() {
        assert!((JAKARTA.to(&PARIS) - 11_570.0).abs() < 50.0, "{}", JAKARTA.to(&PARIS));
        let mut places = Places::default();
        assert!(places.arrive(JAKARTA, 0).is_ok());
        let leap = places.arrive(PARIS, HOUR).err();
        assert!(leap.is_some_and(|leap| leap.seconds == HOUR && leap.distance > 11_000.0));
        // That was somebody else, and has changed nothing.
        assert!(places.arrive(BANDUNG, 2 * HOUR).is_ok());
        assert!(places.arrive(PARIS, 13 * HOUR).is_err(), "it counts from where they were last");
        assert!(places.arrive(PARIS, 14 * HOUR).is_ok());
    }

    #[test]
    fn a_place_somebody_came_to_is_theirs_until_they_have_not_been_there_for_long() {
        let mut places = Places::default();
        assert!(places.arrive(JAKARTA, 0).is_ok() && places.arrive(PARIS, 20 * HOUR).is_ok());
        for n in 0..10 {
            assert!(places.arrive(if n % 2 == 0 { JAKARTA } else { PARIS }, 20 * HOUR + n).is_ok());
        }
        assert!(places.arrive(PARIS, KEPT + 21 * HOUR).is_ok(), "nothing is known of somebody who was away for so long");
        assert!(places.arrive(JAKARTA, KEPT + 21 * HOUR + 1).is_err());
        for n in 0..100_i32 {
            let point = Point { latitude: 0.0, longitude: f64::from(n) * 1.7 };
            assert!(places.arrive(point, 2 * KEPT + i64::from(n) * 12 * HOUR).is_ok());
        }
        assert_eq!(places.0.len(), PLACES);
    }
}
