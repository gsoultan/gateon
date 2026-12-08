// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import type { RouteProblem } from "../../hooks/useRouteProblems";
import type { StatusState } from "../status/statusState";
import type { Route, TargetStats } from "../../types/gateon";
import { routeProblemLabel } from "../RouteProblemBadge";

export interface RouteStatus {
  state: StatusState;
  label: string;
  reason?: string;
}

/**
 * One status per route, from what the gateway reported: paused by the
 * operator, a configuration problem (OPS-N4), or the health of its targets.
 * A route the gateway has no target figures for says it is active, which is
 * its configuration, and nothing about health it was not told.
 */
export function routeStatus(route: Route, problem?: RouteProblem, targets?: TargetStats[]): RouteStatus {
  if (route.disabled) return { state: "off", label: "Paused", reason: "Paused by an operator. It matches no requests." };
  if (problem) {
    const { label, summary } = routeProblemLabel(problem.kind);
    const state: StatusState = problem.kind === "refuses" ? "down" : "degraded";
    return { state, label, reason: `${summary} ${problem.reason}` };
  }
  if (!targets || targets.length === 0) return { state: "up", label: "Active" };
  const alive = targets.filter((t) => t.alive).length;
  if (alive === targets.length) return { state: "up", label: "Healthy" };
  if (alive === 0) return { state: "down", label: "No healthy target", reason: "Every target failed its health check." };
  return {
    state: "degraded",
    label: `${alive} of ${targets.length} healthy`,
    reason: "Some targets failed their health check; the rest carry the traffic.",
  };
}

/** Requests and errors summed across a route's targets, as the gateway counted them. */
export function routeTotals(targets?: TargetStats[]): { requests: number; errors: number } | null {
  if (!targets || targets.length === 0) return null;
  let requests = 0;
  let errors = 0;
  for (const t of targets) {
    requests += t.requestCount || 0;
    errors += t.errorCount || 0;
  }
  return { requests, errors };
}
