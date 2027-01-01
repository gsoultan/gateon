// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How well this gateway is protected.

use beerus::Result;
use gateon_waf::switches::Switches;

use super::control::Control;
use crate::config::{Management, is_public};
use crate::domain::posture::{Coverage, Mode, Protection, Setup, Spot};

/// What the settings make of the gateway's protection.
#[derive(Clone, Debug)]
pub struct Report {
    /// What the gateway's firewall does.
    pub firewall: Mode,
    /// What is in front of each HTTP route.
    pub routes: Coverage,
    /// What the score is made of.
    pub protections: [Protection; 5],
    /// Where the firewall sees nothing or does nothing.
    pub blind: Vec<Spot>,
    /// How many more such places there are.
    pub more_blind: usize,
}

impl Control {
    /// Judges the settings.
    ///
    /// # Errors
    /// When where the management listener is cannot be read from them.
    pub fn posture(&self) -> Result<Report> {
        let now = self.as_it_is();
        let management = now.config.management.as_ref();
        let setup = Setup {
            firewall: now.config.waf.as_ref().and_then(|waf| Switches::of_gateway(waf, &self.tier())),
            routes: now.routes.values().map(AsRef::as_ref).filter(|r| !r.disabled).collect(),
            middlewares: &now.middlewares,
            entrypoints: now.entrypoints.values().map(AsRef::as_ref).collect(),
            is_management_public: is_public(self.env(), management),
            is_management_open: Management::of(self.env(), management)?.is_open_to_all(),
            config: &now.config,
        };
        let (blind, more_blind) = setup.blind_spots();
        Ok(Report {
            firewall: setup.gateway_mode(),
            routes: setup.coverage(),
            protections: setup.protections(),
            blind,
            more_blind,
        })
    }
}
