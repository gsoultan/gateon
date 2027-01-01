// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import type { ServiceInstanceCertificate } from "../../services/gen/gateon/v1/service_pb";
import { DAY_MS } from "../../utils/dashboard";

/** What the gateway's certificate names it, for an instance to check. */
export const GATEWAY_URI = "urn:gateon:service-client";

/** One of a service's instances, as the certificates name it. */
export interface InstanceRow {
  /** The host the certificate is issued for: an IP address or name, no port. */
  host: string;
  /** The port the gateway connects to, or "" when the target names none. */
  port: string;
  /** Its newest certificate that is not revoked, if any. */
  current?: ServiceInstanceCertificate;
}

/** host and port of a target URL, or null when it names neither. */
export function hostPort(url: string): { host: string; port: string } | null {
  try {
    const u = new URL(url.includes("://") ? url : `tcp://${url}`);
    if (!u.hostname) return null;
    return { host: u.hostname.replace(/^\[|\]$/g, ""), port: u.port };
  } catch {
    return null;
  }
}

/**
 * The service's instances, one row per host, each with its newest
 * certificate that is not revoked. certificates is newest first, as the
 * gateway lists them.
 */
export function instanceRows(targetUrls: string[], certificates: ServiceInstanceCertificate[]): InstanceRow[] {
  const rows: InstanceRow[] = [];
  for (const url of targetUrls) {
    const hp = hostPort(url);
    if (!hp || rows.some((r) => r.host.toLowerCase() === hp.host.toLowerCase())) continue;
    const current = certificates.find((c) => !c.revokedAt && c.instance.toLowerCase() === hp.host.toLowerCase());
    rows.push({ ...hp, current });
  }
  return rows;
}

/** A file name for host: only letters, digits, dots and hyphens. */
export function fileStem(host: string): string {
  return host.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^[.-]+/, "") || "instance";
}

/** The first 16 hex digits of a fingerprint, grouped for reading aloud. */
export function shortFingerprint(fp: string): string {
  return (fp.slice(0, 16).match(/.{1,4}/g) || []).join(" ");
}

/** An nginx server block for an instance that serves its app through nginx. */
export function nginxSnippet(stem: string, port: string): string {
  return [
    "server {",
    `    listen ${port || "8443"} ssl;`,
    `    ssl_certificate        /etc/gateon/${stem}.crt;`,
    `    ssl_certificate_key    /etc/gateon/${stem}.key;`,
    "    # Only certificates the gateway's CA signed may connect.",
    "    ssl_client_certificate /etc/gateon/gateon-ca.crt;",
    "    ssl_verify_client      on;",
    "    ssl_protocols          TLSv1.3;",
    "",
    "    location / {",
    "        proxy_pass http://127.0.0.1:3000;  # your app",
    "    }",
    "}",
  ].join("\n");
}

/** A Go server that accepts only the gateway. */
export function goSnippet(stem: string, port: string): string {
  return [
    `caPEM, err := os.ReadFile("gateon-ca.crt")`,
    "if err != nil {",
    "\tlog.Fatal(err)",
    "}",
    "pool := x509.NewCertPool()",
    "pool.AppendCertsFromPEM(caPEM)",
    "srv := &http.Server{",
    `\tAddr:    ":${port || "8443"}",`,
    "\tHandler: app,",
    "\tTLSConfig: &tls.Config{",
    "\t\tMinVersion: tls.VersionTLS13,",
    "\t\tClientCAs:  pool,",
    "\t\tClientAuth: tls.RequireAndVerifyClientCert,",
    "\t\t// The CA also signs instances; accept only the gateway.",
    "\t\tVerifyConnection: func(cs tls.ConnectionState) error {",
    "\t\t\tfor _, u := range cs.PeerCertificates[0].URIs {",
    `\t\t\t\tif u.String() == "${GATEWAY_URI}" {`,
    "\t\t\t\t\treturn nil",
    "\t\t\t\t}",
    "\t\t\t}",
    `\t\t\treturn errors.New("only the gateway may connect")`,
    "\t\t},",
    "\t},",
    "}",
    `log.Fatal(srv.ListenAndServeTLS("${stem}.crt", "${stem}.key"))`,
  ].join("\n");
}

/** Saves text as a file in the browser. */
export function saveText(name: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: "application/x-pem-file" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

/** How close an instance certificate is to expiry, as the warning reads it. */
export interface Expiry {
  /** Whole days left, 0 or less once it has expired. */
  days: number;
  state: "ok" | "soon" | "expired";
}

/**
 * An instance certificate is installed by hand and nothing renews it, so the
 * warning starts as early as for any served certificate (CERT_WARN_DAYS).
 */
export function expiryOf(notAfter: string, now: number, warnDays: number): Expiry | null {
  const end = Date.parse(notAfter);
  if (Number.isNaN(end)) return null;
  const days = Math.floor((end - now) / DAY_MS);
  if (end <= now) return { days: Math.min(days, 0), state: "expired" };
  return { days, state: days < warnDays ? "soon" : "ok" };
}

/** The line under a certificate: its date, and how soon when that matters. */
export function expiryText(notAfter: string, e: Expiry | null): string {
  const date = notAfter.slice(0, 10);
  if (!e || e.state === "ok") return `Expires ${date}`;
  if (e.state === "expired") return `Expired ${date}`;
  if (e.days === 0) return `Expires today (${date})`;
  return `Expires in ${e.days} ${e.days === 1 ? "day" : "days"} (${date})`;
}
