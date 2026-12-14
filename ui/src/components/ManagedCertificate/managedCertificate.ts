// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import type { ManagedCertificate } from "../../services/gen/gateon/v1/publish_pb";

/** Who issued a managed certificate, in the words the dashboard uses elsewhere. */
const ISSUERS: Record<string, string> = {
  cloudflare_origin_ca: "Cloudflare Origin CA",
  acme_dns01: "Let's Encrypt, through Cloudflare DNS",
  gateon_service_client: "Gateon's service CA",
  gateon_origin_pull: "Gateon, uploaded to Cloudflare for origin pulls",
};

export function issuerLabel(issuer: string): string {
  return ISSUERS[issuer] ?? issuer;
}

/** The managed certificates by the id of their entry in the global certificates. */
export function byCertificateId(managed: ManagedCertificate[] | undefined): Map<string, ManagedCertificate> {
  const out = new Map<string, ManagedCertificate>();
  for (const m of managed ?? []) {
    if (m.certificateId) out.set(m.certificateId, m);
  }
  return out;
}

/** What the marker says about one managed certificate. */
export function managedSummary(m: ManagedCertificate): { failing: boolean; label: string; detail: string } {
  const renews = m.renewAfter ? `renews after ${m.renewAfter.slice(0, 10)}` : "renewed automatically";
  if (m.lastError) {
    return {
      failing: true,
      label: "Renewal failing",
      detail: `Obtained from ${issuerLabel(m.issuer)}; the last renewal failed: ${m.lastError}`,
    };
  }
  return {
    failing: false,
    label: "Managed",
    detail: `Obtained from ${issuerLabel(m.issuer)} and ${renews}. Gateon replaces its files when it renews, so edits to them do not last.`,
  };
}
