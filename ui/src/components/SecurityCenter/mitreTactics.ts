// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import type { SecurityIncident } from "../../hooks/useSecurityIncidents";

/** The enterprise ATT&CK tactics, in kill-chain order. */
export const ATTACK_TACTICS = [
  "Reconnaissance",
  "Resource Development",
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact",
] as const;

const SEVERITY_RANK: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };

export interface MatrixTechnique {
  id: string;
  name: string;
  /** Incidents that carried this technique. */
  incidents: number;
  /** The highest severity among those incidents, lower-cased. */
  severity: string;
}

export interface MatrixColumn {
  tactic: string;
  techniques: MatrixTechnique[];
}

/**
 * Folds the gateway's correlated incidents into ATT&CK columns. Only
 * techniques the correlator attached are shown; nothing is inferred here. A
 * tactic the list above does not name is kept, after the known ones, so a new
 * mapping on the gateway is never dropped by the dashboard.
 */
export function buildMitreMatrix(incidents: SecurityIncident[]): MatrixColumn[] {
  const byTactic = new Map<string, Map<string, MatrixTechnique>>();
  for (const inc of incidents) {
    const sev = (inc.severity || "").toLowerCase();
    const seen = new Set<string>();
    for (const t of inc.techniques ?? []) {
      const key = `${t.tactic}|${t.id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const column = byTactic.get(t.tactic) ?? new Map<string, MatrixTechnique>();
      byTactic.set(t.tactic, column);
      const cell = column.get(t.id) ?? { id: t.id, name: t.name, incidents: 0, severity: sev };
      cell.incidents += 1;
      if ((SEVERITY_RANK[sev] ?? 0) > (SEVERITY_RANK[cell.severity] ?? 0)) cell.severity = sev;
      column.set(t.id, cell);
    }
  }
  const known: readonly string[] = ATTACK_TACTICS;
  const extra = [...byTactic.keys()].filter((t) => !known.includes(t)).sort();
  return [...known, ...extra].map((tactic) => ({
    tactic,
    techniques: [...(byTactic.get(tactic)?.values() ?? [])].sort((a, b) => b.incidents - a.incidents || a.id.localeCompare(b.id)),
  }));
}
