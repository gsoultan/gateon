// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Moving the traffic of a service to other targets step by step.

use std::collections::BTreeMap;
use std::time::Duration;

use beerus::Result;
use gateon_proto::v1::{Service, StartCanaryRequest, Target};

use super::fail::invalid;
use super::service::{Policy, usual};
use super::target::Scheme;

/// How close steps can be: what they are judged by does not change faster.
const LEAST: Duration = Duration::from_secs(1);
/// The longest it may take, in minutes.
const LONGEST: i32 = 7 * 24 * 60;
const STEPS: i32 = 10;

/// What a service has done since the gateway was started.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Served {
    /// Requests.
    pub requests: u64,
    /// Those of them that failed.
    pub errors: u64,
    /// In how many milliseconds all but one in a hundred are answered.
    pub p99_ms: f64,
}

/// How traffic is moved.
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    /// Of which service.
    pub service: String,
    /// What each target's weight is before and after.
    weights: BTreeMap<String, (i32, i32)>,
    /// In how many steps.
    pub steps: u32,
    /// How long after one comes the next.
    pub every: Duration,
    max_error_rate: f64,
    max_p99_ms: i32,
}

impl Plan {
    /// Plans what is asked for.
    ///
    /// # Errors
    /// When it could not move any traffic, or would leave none a target.
    pub fn of(service: &Service, asked: &StartCanaryRequest) -> Result<Self> {
        let id = &service.id;
        let refused = |why: String| Err(invalid(format!("canary cannot run: {why}")));
        if Policy::parse(&service.load_balancer_policy) != Some(Policy::RoundRobin) {
            let policy = &service.load_balancer_policy;
            return refused(format!("service {id:?} balances with {policy}, which reads no weights; switch it to round robin"));
        }
        if matches!(usual(service)?, Scheme::Tcp | Scheme::Udp) {
            return refused(format!("service {id:?} carries connections, which are not shared out by weight"));
        }
        let wanted = |url: &str| asked.target_weights.iter().find(|t| t.url == url).map(|t| t.weight);
        let targets = service.weighted_targets.iter();
        let weights: BTreeMap<_, _> = targets.filter_map(|t| Some((t.url.clone(), (t.weight, wanted(&t.url)?)))).collect();
        if weights.is_empty() {
            return refused(format!("none of the weights is of a target of service {id:?}"));
        }
        if weights.values().any(|(_, to)| !(0..=1_000_000).contains(to)) {
            return refused("a weight is from 0 to 1000000".into());
        }
        if service.weighted_targets.iter().all(|t| wanted(&t.url).unwrap_or(t.weight) == 0) {
            return refused(format!("every target of service {id:?} would have weight 0, so none would get traffic"));
        }
        if !asked.max_error_rate.is_finite() || asked.max_error_rate < 0.0 || asked.max_p99_latency_ms < 0 {
            return refused("a limit is 0, for none, or more".into());
        }
        let whole = Duration::from_secs(60) * u32::try_from(asked.duration_minutes.clamp(1, LONGEST)).unwrap_or(1);
        let steps = if asked.steps > 0 { asked.steps } else { STEPS };
        // It still takes as long as was asked for.
        let most = u32::try_from(whole.as_secs() / LEAST.as_secs()).unwrap_or(u32::MAX);
        let steps = u32::try_from(steps).unwrap_or(1).min(most);
        Ok(Self {
            service: id.clone(),
            weights,
            steps,
            every: whole / steps,
            max_error_rate: asked.max_error_rate.into(),
            max_p99_ms: asked.max_p99_latency_ms,
        })
    }

    /// The weight of a target after `done` steps, if it is moved.
    fn weight(&self, url: &str, done: u32) -> Option<i32> {
        let (from, to) = *self.weights.get(url)?;
        let moved = i64::from(to - from) * i64::from(done) / i64::from(self.steps);
        i32::try_from(i64::from(from) + moved).ok()
    }

    /// Whether the targets still have the weights they got after `done`
    /// steps, and none of them is gone.
    pub fn is_held(&self, service: &Service, done: u32) -> bool {
        let is_so = |(url, _): (&String, _)| {
            service.weighted_targets.iter().any(|t| t.url == *url && Some(t.weight) == self.weight(url, done))
        };
        self.weights.iter().all(is_so)
    }

    /// Gives the targets their weights after `done` steps.
    pub fn apply(&self, targets: &mut [Target], done: u32) {
        for target in targets {
            target.weight = self.weight(&target.url, done).unwrap_or(target.weight);
        }
    }

    /// What was wrong with a step, by what was served in it alone. A step
    /// that served nothing is not wrong.
    pub fn breach(&self, before: Served, now: Served) -> Option<String> {
        let served = now.requests.saturating_sub(before.requests);
        let failed = now.errors.saturating_sub(before.errors);
        if served == 0 {
            return None;
        }
        #[expect(clippy::cast_precision_loss, reason = "a rate for people")]
        let rate = failed as f64 * 100.0 / served as f64;
        if self.max_error_rate > 0.0 && rate > self.max_error_rate {
            let most = self.max_error_rate;
            return Some(format!("{rate:.1}% of this step's {served} requests failed (max {most:.1}%)"));
        }
        let is_slow = self.max_p99_ms > 0 && now.p99_ms > f64::from(self.max_p99_ms);
        is_slow.then(|| format!("p99 latency {:.0} ms (max {} ms)", now.p99_ms, self.max_p99_ms))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn target(url: &str, weight: i32) -> Target {
        Target { url: url.into(), weight, ..Target::default() }
    }

    /// A service with an old target and a new one.
    pub fn service() -> Service {
        let weighted_targets = vec![target("http://old:1", 100), target("http://new:1", 0), target("http://other:1", 7)];
        Service { id: "s".into(), weighted_targets, ..Service::default() }
    }

    /// All of the traffic of the old one to the new one.
    pub fn asked() -> StartCanaryRequest {
        StartCanaryRequest {
            service_id: "s".into(),
            target_weights: vec![target("http://old:1", 0), target("http://new:1", 100)],
            duration_minutes: 1,
            steps: 3,
            max_error_rate: 5.0,
            max_p99_latency_ms: 500,
        }
    }

    fn weights(service: &Service) -> Vec<i32> {
        service.weighted_targets.iter().map(|t| t.weight).collect()
    }

    #[test]
    fn traffic_moves_in_even_steps() -> Result<()> {
        let mut service = service();
        let plan = Plan::of(&service, &asked())?;
        assert_eq!((plan.steps, plan.every), (3, Duration::from_secs(20)));
        for (done, expected) in [(1, [67, 33, 7]), (2, [34, 66, 7]), (3, [0, 100, 7]), (0, [100, 0, 7])] {
            plan.apply(&mut service.weighted_targets, done);
            assert_eq!(weights(&service), expected);
            assert!(plan.is_held(&service, done) && !plan.is_held(&service, done + 1));
        }
        service.weighted_targets.pop();
        assert!(plan.is_held(&service, 0));
        service.weighted_targets.pop();
        assert!(!plan.is_held(&service, 0));
        Ok(())
    }

    #[test]
    fn steps_are_no_closer_than_they_can_be_judged() -> Result<()> {
        let plan = |minutes, steps| {
            Plan::of(&service(), &StartCanaryRequest { duration_minutes: minutes, steps, ..asked() }).map(|p| (p.steps, p.every))
        };
        assert_eq!(plan(1, 1_000_000)?, (60, Duration::from_secs(1)));
        assert_eq!(plan(0, 0)?, (10, Duration::from_secs(6)));
        assert_eq!(plan(-5, -5)?, (10, Duration::from_secs(6)));
        assert_eq!(plan(i32::MAX, 1)?, (1, Duration::from_secs(7 * 24 * 60 * 60)));
        Ok(())
    }

    #[test]
    fn what_could_move_nothing_is_refused() {
        type Change = fn(&mut Service, &mut StartCanaryRequest);
        let changes: [(&str, Change); 8] = [
            ("round robin", |s, _| s.load_balancer_policy = "least_conn".into()),
            ("connections", |s, _| s.backend_type = "tcp".into()),
            ("none of the weights", |_, a| a.target_weights.clear()),
            ("none of the weights", |_, a| a.target_weights.iter_mut().for_each(|t| t.url.push('x'))),
            ("from 0", |_, a| a.target_weights.iter_mut().for_each(|t| t.weight = -1)),
            ("none would get traffic", |s, a| {
                s.weighted_targets.truncate(2);
                a.target_weights.iter_mut().for_each(|t| t.weight = 0);
            }),
            ("a limit", |_, a| a.max_error_rate = f32::NAN),
            ("a limit", |_, a| a.max_p99_latency_ms = -1),
        ];
        for (why, change) in changes {
            let (mut service, mut asked) = (service(), asked());
            change(&mut service, &mut asked);
            assert!(Plan::of(&service, &asked).is_err_and(|e| e.message.contains(why)), "{why}");
        }
    }

    #[test]
    fn a_step_is_judged_by_what_it_served() -> Result<()> {
        let plan = Plan::of(&service(), &asked())?;
        let served = |requests, errors, p99_ms| Served { requests, errors, p99_ms };
        // What went wrong before the step is not the step's.
        let long = served(10_000, 900, 20.0);
        assert!(plan.breach(long, served(10_100, 950, 20.0)).is_some_and(|why| why.contains("50.0% of this step's 100")));
        assert_eq!(plan.breach(long, served(10_100, 905, 500.0)), None);
        assert!(plan.breach(long, served(10_100, 900, 501.0)).is_some_and(|why| why.contains("p99")));
        assert_eq!(plan.breach(long, served(10_000, 900, 900.0)), None);
        let none = Plan::of(&service(), &StartCanaryRequest { max_error_rate: 0.0, max_p99_latency_ms: 0, ..asked() })?;
        assert_eq!(none.breach(long, served(10_100, 1000, 9_000.0)), None);
        Ok(())
    }
}
