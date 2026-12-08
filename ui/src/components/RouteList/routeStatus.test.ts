// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { describe, expect, test } from "bun:test";
import type { Route, TargetStats } from "../../types/gateon";
import { routeStatus, routeTotals } from "./routeStatus";

const route = (over: Partial<Route> = {}): Route => ({
  id: "r1",
  type: "http",
  entrypoints: [],
  rule: "Host(`a`)",
  priority: 0,
  middlewares: [],
  serviceId: "svc",
  ...over,
});
const target = (alive: boolean, requestCount = 0, errorCount = 0): TargetStats => ({
  url: "http://t",
  alive,
  requestCount,
  errorCount,
  avgLatencyMs: 0,
  activeConn: 0,
});

describe("a route's status in the list", () => {
  test("a paused route says paused, whatever its targets", () => {
    expect(routeStatus(route({ disabled: true }), undefined, [target(false)]).label).toBe("Paused");
  });

  test("a configuration problem outranks target health", () => {
    const s = routeStatus(route(), { routeId: "r1", route: "a", kind: "refuses", reason: "x" }, [target(true)]);
    expect(s).toMatchObject({ state: "down", label: "Refuses requests" });
  });

  test("with no target figures it claims nothing about health", () => {
    expect(routeStatus(route(), undefined, [])).toEqual({ state: "up", label: "Active" });
  });

  test("counts healthy targets when some are down", () => {
    expect(routeStatus(route(), undefined, [target(true), target(false)]).label).toBe("1 of 2 healthy");
    expect(routeStatus(route(), undefined, [target(false)]).state).toBe("down");
  });

  test("sums requests and errors across targets", () => {
    expect(routeTotals([target(true, 10, 1), target(true, 5, 2)])).toEqual({ requests: 15, errors: 3 });
    expect(routeTotals([])).toBeNull();
  });
});
