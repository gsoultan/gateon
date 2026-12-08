// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { describe, expect, test } from "bun:test";
import type { SecurityIncident } from "../../hooks/useSecurityIncidents";
import { ATTACK_TACTICS, buildMitreMatrix } from "./mitreTactics";

const incident = (severity: string, techniques: SecurityIncident["techniques"]): SecurityIncident => ({
  id: Math.random().toString(36),
  sourceKey: "k",
  sourceIp: "203.0.113.9",
  firstSeen: "",
  lastSeen: "",
  severity,
  score: 1,
  signalCount: 1,
  signalTypes: [],
  techniques,
});

const scan = { id: "T1595", name: "Active Scanning", tactic: "Reconnaissance" };
const exploit = { id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access" };

describe("the ATT&CK matrix", () => {
  test("keeps every tactic column in kill-chain order, empty ones included", () => {
    const m = buildMitreMatrix([]);
    expect(m.map((c) => c.tactic)).toEqual([...ATTACK_TACTICS]);
    expect(m.every((c) => c.techniques.length === 0)).toBe(true);
  });

  test("counts incidents per technique and keeps the worst severity", () => {
    const m = buildMitreMatrix([incident("medium", [scan, exploit]), incident("critical", [scan]), incident("low", [scan])]);
    const recon = m.find((c) => c.tactic === "Reconnaissance")!;
    expect(recon.techniques).toEqual([{ id: "T1595", name: "Active Scanning", incidents: 3, severity: "critical" }]);
    expect(m.find((c) => c.tactic === "Initial Access")!.techniques[0].incidents).toBe(1);
  });

  test("counts a technique once per incident even if listed twice", () => {
    const m = buildMitreMatrix([incident("high", [scan, scan])]);
    expect(m.find((c) => c.tactic === "Reconnaissance")!.techniques[0].incidents).toBe(1);
  });

  test("keeps a tactic the dashboard does not know, after the known ones", () => {
    const m = buildMitreMatrix([incident("high", [{ id: "T9999", name: "New", tactic: "Zeta" }])]);
    expect(m.at(-1)).toMatchObject({ tactic: "Zeta" });
    expect(m).toHaveLength(ATTACK_TACTICS.length + 1);
  });
});
