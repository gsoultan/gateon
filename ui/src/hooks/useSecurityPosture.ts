// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "./api";

export interface SiemStats {
  enqueued: number;
  shipped: number;
  dropped: number;
  errors: number;
}

export interface SiemStatus {
  enabled: boolean;
  endpoint?: string;
  format?: string;
  transport?: string;
  queueSize?: number;
  stats: SiemStats;
}

/** What the Wardeon exporter has done since the gateway started (ADR 0116). */
export interface WardeonStats {
  enqueued: number;
  shipped: number;
  /** Lost to a full queue, to export turned off while waiting, or to shutdown. */
  dropped: number;
  /** In a batch the hub refused as malformed; not sent again. */
  rejected: number;
  /** Failed Push calls; each is retried unless rejected. */
  failures: number;
}

/** How the hub blocks addresses here (ADR 0117). */
export interface WardeonBlockingStatus {
  enabled: boolean;
  /** Addresses it has blocked here now, as of the last look. */
  standing: number;
  /** Counted since the gateway started, as is refused. */
  blocked: number;
  refused: number;
  /** What went wrong, in the gateway's words; never the raw error. */
  lastError?: string;
  lastErrorAt?: string;
  lastAnswerAt?: string;
}

export interface WardeonStatus {
  enabled: boolean;
  url?: string;
  sender?: string;
  queueSize: number;
  queued: number;
  stats: WardeonStats;
  /** What went wrong, in the gateway's words; never the raw error. */
  lastError?: string;
  lastErrorAt?: string;
  lastShippedAt?: string;
  /** Absent from a gateway older than this field. */
  blocking?: WardeonBlockingStatus;
}

/** Enabled HTTP routes by the mode of the WAF that inspects each one. */
export interface RouteCoverage {
  total: number;
  enforcing: number;
  detecting: number;
  unprotected: number;
  /** Routes running the upload signature engine (file_security). */
  signatureScanning: number;
  /** Routes carrying a bot_management middleware. */
  botManagement: number;
  /** Routes carrying a ratelimit or inflightreq middleware. */
  rateLimited: number;
  /** Routes whose WAF has every attack category switched off: not blocking. */
  categoriesOff?: number;
}

/**
 * "enforce" blocks, "detect" is audit-only (records and forwards), "off";
 * "no_categories" runs with every attack family switched off (ADR 0064).
 */
export type WafMode = "enforce" | "detect" | "off" | "no_categories";

export interface WafPosture {
  enabled: boolean;
  /** The gateway-wide WAF's effective mode. */
  mode: WafMode;
  routes: RouteCoverage;
  /** What the old auto_update_rules flag does: load rules already on disk. */
  customRulesFromDisk: boolean;
  lastUpdated?: string;
}

export interface ClamavPosture {
  enabled: boolean;
  installed: boolean;
  lastScan?: string;
  lastResult?: string;
  lastError?: string;
}

/** The upload signature engine as routes run it: only inside file_security. */
export interface SignaturePosture {
  enabled: boolean;
  routes: number;
  ruleCount: number;
}

export interface PostureControl {
  id: string;
  label: string;
  weight: number;
  state: "on" | "partial" | "off";
  /** 0..1, the share of weight earned. */
  credit: number;
  detail: string;
}

/** Computed from configuration only; see ADR 0048. */
export interface PostureScore {
  percent: number;
  controls: PostureControl[];
}

export interface FimStatus {
  enabled: boolean;
  watchedPaths?: string[];
  baselineFiles?: number;
  lastScan?: string;
  totalDrift?: number;
}

export interface EbpfPosture {
  enabled: boolean;
  attached: boolean;
  interface?: string;
  attachMode?: string;
  shunnedIps: number;
}

export type BlindSpotKind =
  | "l4_passthrough"
  | "l4_open_to_all"
  | "waf_off"
  | "waf_detect_only"
  | "waf_no_categories"
  | "websocket_messages";

/** One place the WAF does not judge traffic, or judges and does not refuse. */
export interface BlindSpot {
  kind: BlindSpotKind;
  /** Empty for a gateway-wide entry. */
  route?: string;
  name?: string;
}

/** Computed from configuration only; the server caps the list. */
export interface BlindSpotReport {
  spots: BlindSpot[];
  /** How many more there are past the server's cap. */
  omitted?: number;
}

export interface SecurityPosture {
  version: string;
  generatedAt: string;
  waf: WafPosture;
  clamav: ClamavPosture;
  signatures: SignaturePosture;
  siem: SiemStatus;
  /** Absent from a gateway older than the Wardeon exporter. */
  wardeon?: WardeonStatus;
  fim?: FimStatus;
  ebpf: EbpfPosture;
  score: PostureScore;
  /** Absent from a gateway older than this report field. */
  blindSpots?: BlindSpotReport;
}

export function useSecurityPosture(refetchIntervalMs = 15000) {
  return useQuery<SecurityPosture>({
    queryKey: ["security-posture"],
    queryFn: async () => {
      const res = await apiFetch("/v1/security/posture");
      if (!res.ok) throw new Error("Failed to fetch security posture");
      return res.json();
    },
    refetchInterval: refetchIntervalMs,
  });
}
