// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which route a request takes.

use std::cmp::Reverse;

use gateon_proto::v1::entry_point::{Protocol, Type};
use gateon_proto::v1::{EntryPoint, Route};

/// The protocol a route is for.
pub fn protocol(route: &Route) -> String {
    match route.r#type.trim().to_ascii_lowercase().as_str() {
        "" | "graphql" => "http".into(),
        other => other.into(),
    }
}

/// Whether the requests of an entrypoint may take it. One that names none is
/// on all.
pub fn is_on(route: &Route, entrypoint: &str) -> bool {
    route.entrypoints.is_empty() || route.entrypoints.iter().any(|e| e == entrypoint)
}

/// Whether what an entrypoint listens for can be for it: datagrams are for a
/// route of `udp`, and everything else comes over a connection or HTTP/3.
pub fn is_carried(route: &Route, entrypoint: &EntryPoint) -> bool {
    match protocol(route).as_str() {
        "udp" => entrypoint.protocols.contains(&Protocol::UdpProto),
        "tcp" => entrypoint.protocols.contains(&Protocol::TcpProto),
        _ => entrypoint.r#type != Type::Udp,
    }
}

/// The routes that are in use, in the order they are tried: the first whose
/// rule takes a request has it. Of two with one priority the longer rule
/// says more.
pub fn in_order<'a>(routes: impl Iterator<Item = &'a Route>) -> Vec<&'a Route> {
    let mut routes: Vec<&Route> = routes.filter(|r| !r.disabled).collect();
    routes.sort_by_key(|r| (Reverse(r.priority), Reverse(r.rule.len()), r.id.as_str()));
    routes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_to_be_tried_is_the_one_that_says_most() {
        let route = |id: &str, priority, rule: &str| Route { id: id.into(), priority, rule: rule.into(), ..Route::default() };
        let off = Route { disabled: true, ..route("off", 9, "Path(`/`)") };
        let routes = [
            route("c", 0, "PathPrefix(`/`)"),
            route("b", 0, "PathPrefix(`/a`)"),
            route("a", 0, "PathPrefix(`/b`)"),
            route("d", 1, ""),
            off,
        ];
        let order: Vec<&str> = in_order(routes.iter()).iter().map(|r| r.id.as_str()).collect();
        assert_eq!(order, ["d", "a", "b", "c"]);
        let named = Route { entrypoints: vec!["web".into()], ..Route::default() };
        assert!(is_on(&named, "web") && !is_on(&named, "tcp") && is_on(&Route::default(), "tcp"));
        assert_eq!(protocol(&Route { r#type: " GraphQL".into(), ..Route::default() }), "http");
    }
}
