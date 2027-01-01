// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from "bun:test";
import { create } from "@bufbuild/protobuf";
import { ServiceInstanceCertificateSchema } from "../../services/gen/gateon/v1/service_pb";
import { GATEWAY_URI, expiryOf, expiryText, fileStem, goSnippet, hostPort, instanceRows, nginxSnippet, shortFingerprint } from "./serviceMtls";

const cert = (instance: string, serial: string, revokedAt = "") =>
  create(ServiceInstanceCertificateSchema, { instance, serial, revokedAt });

test("targets are read as the gateway issues certificates for them", () => {
  expect(hostPort("https://10.0.0.12:8080")).toEqual({ host: "10.0.0.12", port: "8080" });
  expect(hostPort("h2://[fd00::1]:9000")).toEqual({ host: "fd00::1", port: "9000" });
  expect(hostPort("app.internal:443")).toEqual({ host: "app.internal", port: "443" });
  expect(hostPort("")).toBeNull();
});

test("each instance shows its newest certificate that is not revoked", () => {
  const rows = instanceRows(
    ["https://10.0.0.12:8080", "https://10.0.0.12:8081", "https://10.0.0.13:8080"],
    [cert("10.0.0.12", "c", "2026-12-12T00:00:00Z"), cert("10.0.0.12", "b"), cert("10.0.0.12", "a")],
  );
  expect(rows.map((r) => r.host)).toEqual(["10.0.0.12", "10.0.0.13"]);
  expect(rows[0].current?.serial).toBe("b");
  expect(rows[1].current).toBeUndefined();
});

test("file names and fingerprints are safe to show and save", () => {
  expect(fileStem("fd00::1")).toBe("fd00-1");
  expect(fileStem("../etc/passwd")).toBe("etc-passwd");
  expect(shortFingerprint("0123456789abcdef0123")).toBe("0123 4567 89ab cdef");
});

test("the install snippets name the instance's files and accept only the gateway", () => {
  expect(nginxSnippet("10.0.0.12", "8080")).toContain("listen 8080 ssl;");
  expect(nginxSnippet("10.0.0.12", "8080")).toContain("ssl_verify_client      on;");
  const go = goSnippet("10.0.0.12", "8080");
  expect(go).toContain(GATEWAY_URI);
  expect(go).toContain('ListenAndServeTLS("10.0.0.12.crt", "10.0.0.12.key")');
  expect(go).toContain("RequireAndVerifyClientCert");
});

test("an instance certificate is flagged from 30 days before it expires", () => {
  const now = Date.parse("2027-01-01T00:00:00Z");
  expect(expiryOf("2027-03-01T00:00:00Z", now, 30)).toEqual({ days: 59, state: "ok" });
  expect(expiryOf("2027-01-31T00:00:00Z", now, 30)).toEqual({ days: 30, state: "ok" });
  expect(expiryOf("2027-01-30T23:00:00Z", now, 30)).toEqual({ days: 29, state: "soon" });
  expect(expiryOf("2027-01-01T12:00:00Z", now, 30)).toEqual({ days: 0, state: "soon" });
  expect(expiryOf("2026-12-31T00:00:00Z", now, 30)).toEqual({ days: -1, state: "expired" });
  expect(expiryOf("", now, 30)).toBeNull();
});

test("the expiry line says how soon only when it is soon", () => {
  const now = Date.parse("2027-01-01T00:00:00Z");
  const line = (at: string) => expiryText(at, expiryOf(at, now, 30));
  expect(line("2027-03-01T00:00:00Z")).toBe("Expires 2027-03-01");
  expect(line("2027-01-02T00:00:00Z")).toBe("Expires in 1 day (2027-01-02)");
  expect(line("2027-01-11T00:00:00Z")).toBe("Expires in 10 days (2027-01-11)");
  expect(line("2027-01-01T12:00:00Z")).toBe("Expires today (2027-01-01)");
  expect(line("2026-12-31T00:00:00Z")).toBe("Expired 2026-12-31");
});
