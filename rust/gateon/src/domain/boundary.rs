// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which settings only an administrator may change: those that decide who
//! can reach the management plane or sign in to it, whom the gateway trusts,
//! what it runs on its host, and what record is kept of any of it.
//!
//! An operator may save the settings, and the dashboard sends all of them
//! back, so what counts is a change.

use gateon_proto::v1::{
    BotManagementConfig, ClamavConfig, DebuggerConfig, EbpfConfig, GlobalConfig, LogConfig, RedisConfig, TlsConfig, WafConfig,
};

/// Adds the closed fields of a section that changed to `$found`. Every field
/// has to be in one of the lists, or this does not compile: one that is new
/// is closed or open because somebody said so.
macro_rules! section {
    ($found:ident, $at:literal, $stored:expr, $proposed:expr,
     $kind:ident { open: [$($open:ident)*], closed: [$($closed:ident)*] }) => {{
        let (stored, proposed): (&$kind, &$kind) = (&$stored, &$proposed);
        let $kind { $($open: _,)* $($closed,)* } = proposed;
        $(if *$closed != stored.$closed { $found.push(concat!($at, stringify!($closed))); })*
    }};
}

/// A section that is not there is one with nothing set.
fn of<T: Clone + Default>(section: Option<&T>) -> T {
    section.cloned().unwrap_or_default()
}

/// The sections of the settings in which the two differ.
pub fn sections(stored: &GlobalConfig, proposed: &GlobalConfig) -> Vec<&'static str> {
    macro_rules! differ {
        ($($name:ident)*) => {{
            let GlobalConfig { $($name),* } = proposed;
            [$((stored.$name != *$name, stringify!($name))),*]
        }};
    }
    let all = differ!(
        auth management audit rbac ai update cloudflare wardeon tls redis log waf ebpf debugger otel transport ha anomaly_detection
        geoip security_advanced alerting profile
    );
    all.into_iter().filter(|(is_other, _)| *is_other).map(|(_, name)| name).collect()
}

/// The settings only an administrator may change that `proposed` changes.
pub fn changes(stored: &GlobalConfig, proposed: &GlobalConfig) -> Vec<&'static str> {
    let mut found = Vec::new();
    macro_rules! whole {
        ($($name:ident)*) => {
            $(if of(stored.$name.as_ref()) != of($name.as_ref()) { found.push(stringify!($name)); })*
        };
    }
    let GlobalConfig {
        auth,
        management,
        audit,
        rbac,
        ai,
        update,
        cloudflare,
        wardeon,
        // By their fields, below.
        tls: _,
        redis: _,
        log: _,
        waf: _,
        ebpf: _,
        debugger: _,
        // An operator's.
        otel: _,
        transport: _,
        ha: _,
        anomaly_detection: _,
        geoip: _,
        security_advanced: _,
        alerting: _,
        profile: _,
    } = proposed;
    whole!(auth management audit rbac ai update cloudflare wardeon);
    parts(stored, proposed, &mut found);
    firewall(&of(stored.waf.as_ref()), &of(proposed.waf.as_ref()), &mut found);
    found
}

fn parts(stored: &GlobalConfig, proposed: &GlobalConfig, found: &mut Vec<&'static str>) {
    section!(found, "tls.", of(stored.tls.as_ref()), of(proposed.tls.as_ref()), TlsConfig {
        open: [enabled email domains auto_redirect min_tls_version max_tls_version cipher_suites certificates acme],
        // Whether clients need a certificate, and whose are trusted.
        closed: [client_auth_type client_authorities]
    });
    section!(found, "redis.", of(stored.redis.as_ref()), of(proposed.redis.as_ref()), RedisConfig {
        open: [enabled],
        closed: [addr password db]
    });
    section!(found, "log.", of(stored.log.as_ref()), of(proposed.log.as_ref()), LogConfig {
        open: [level development format path_stats_retention_days access_log_retention_days security_threat_retention_days
            trace_archive_enabled trace_archive_retention_days trace_archive_max_size_mb security_threat_archive_enabled
            security_threat_archive_max_size_mb],
        // A short time deletes the audit trail, and archives keep it.
        closed: [audit_log_retention_days archive_on_retention]
    });
    section!(found, "ebpf.", of(stored.ebpf.as_ref()), of(proposed.ebpf.as_ref()), EbpfConfig {
        open: [xdp_rate_limit tc_filtering xdp_ip_shunning xdp_load_balancing allow_generic_xdp],
        closed: [enabled interface enable_knocking mgmt_port knocking_sequence enable_mgmt_whitelist mgmt_whitelist_ips]
    });
    section!(
        found,
        "debugger.",
        of(stored.debugger.as_ref()),
        of(proposed.debugger.as_ref()),
        DebuggerConfig {
            open: [max_body_size],
            // It records requests whole, with the credentials in them.
            closed: [enabled]
        }
    );
}

fn firewall(stored: &WafConfig, proposed: &WafConfig, found: &mut Vec<&'static str>) {
    section!(found, "waf.", stored, proposed, WafConfig {
        open: [enabled paranoia_level custom_directives wordpress ip_reputation dos_protection malware_detection dlp
            anomaly_threshold request_body_limit response_body_limit audit_log_relevant_only audit_log_all_requests
            bot_management allowed_admin_ips auto_update_rules clamav entropy_threshold disable_entropy tier
            enable_body_entropy enable_fingerprint_validation enable_confidence_scoring audit_only app_profiles ssrf_protection
            origins dlp_action categories],
        // A file that is appended to, a server that gets every upload and
        // says it is clean, and which header names the client.
        closed: [audit_log_path clamav_addr trust_cloudflare_headers]
    });
    section!(found, "waf.bot_management.", of(stored.bot_management.as_ref()), of(proposed.bot_management.as_ref()),
    BotManagementConfig {
        open: [enabled enable_js_challenge enable_browser_integrity challenge_timeout_seconds secret_key],
        // Who passes a challenge as a crawler.
        closed: [ai_agent_ranges]
    });
    section!(found, "waf.clamav.", of(stored.clamav.as_ref()), of(proposed.clamav.as_ref()), ClamavConfig {
        open: [full_scan_schedule low_resource_mode database_update_schedule app_update_schedule],
        // What is installed and run on the gateway's own host.
        closed: [installation_mode auto_install docker_image clamav_addr]
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    type Change = fn(&mut GlobalConfig);

    #[test]
    fn what_only_an_administrator_may_change_is_named() {
        let stored = GlobalConfig { waf: Some(WafConfig::default()), ..GlobalConfig::default() };
        let changed = |change: fn(&mut GlobalConfig)| {
            let mut proposed = stored.clone();
            change(&mut proposed);
            changes(&stored, &proposed)
        };
        assert!(changed(|_| ()).is_empty());
        // A section sent back empty is no change.
        assert!(changed(|c| (c.auth, c.redis, c.ebpf) = (Some(Default::default()), Some(Default::default()), None)).is_empty());
        let open: [Change; 5] = [
            |c| c.waf.get_or_insert_default().enabled = true,
            |c| c.waf.get_or_insert_default().clamav.get_or_insert_default().low_resource_mode = true,
            |c| c.redis.get_or_insert_default().enabled = true,
            |c| c.profile = "minimal".into(),
            |c| c.tls.get_or_insert_default().acme.get_or_insert_default().enabled = true,
        ];
        for (at, change) in open.into_iter().enumerate() {
            assert_eq!(changed(change), Vec::<&str>::new(), "{at}");
        }
        let closed: [(Change, &str); 13] = [
            (|c| c.auth.get_or_insert_default().enabled = true, "auth"),
            (|c| c.management.get_or_insert_default().bind = "x".into(), "management"),
            (|c| c.audit.get_or_insert_default().enabled = true, "audit"),
            (|c| c.rbac.get_or_insert_default().roles.push(Default::default()), "rbac"),
            (|c| c.ai.get_or_insert_default().enabled = true, "ai"),
            (|c| c.wardeon.get_or_insert_default().sender = "x".into(), "wardeon"),
            (|c| c.update.get_or_insert_default().check_disabled = true, "update"),
            (|c| c.cloudflare.get_or_insert_default().api_token = "x".into(), "cloudflare"),
            (|c| c.tls.get_or_insert_default().client_auth_type = "x".into(), "tls.client_auth_type"),
            (|c| c.redis.get_or_insert_default().addr = "x".into(), "redis.addr"),
            (|c| c.log.get_or_insert_default().audit_log_retention_days = 1, "log.audit_log_retention_days"),
            (|c| c.ebpf.get_or_insert_default().mgmt_port = 1, "ebpf.mgmt_port"),
            (|c| c.waf.get_or_insert_default().clamav.get_or_insert_default().auto_install = true, "waf.clamav.auto_install"),
        ];
        for (change, name) in closed {
            assert_eq!(changed(change), [name]);
        }
    }
}
