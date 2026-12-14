// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from "bun:test";
import { create } from "@bufbuild/protobuf";
import { ManagedCertificateSchema } from "../../services/gen/gateon/v1/publish_pb";
import { byCertificateId, managedSummary } from "./managedCertificate";

const managed = (certificateId: string, lastError = "") =>
  create(ManagedCertificateSchema, { id: `m-${certificateId}`, certificateId, issuer: "acme_dns01", renewAfter: "2027-02-01T00:00:00Z", lastError });

test("a certificate entry is marked by the managed certificate that names it", () => {
  const map = byCertificateId([managed("cert-a"), managed("")]);
  expect(map.get("cert-a")?.id).toBe("m-cert-a");
  // One with no entry, such as the gateway's own client certificate, marks nothing.
  expect(map.size).toBe(1);
  expect(byCertificateId(undefined).size).toBe(0);
});

test("the marker says who issued it and when it renews", () => {
  const s = managedSummary(managed("cert-a"));
  expect(s).toMatchObject({ failing: false, label: "Managed" });
  expect(s.detail).toContain("Let's Encrypt");
  expect(s.detail).toContain("2027-02-01");
});

test("a failed renewal is shown, with its error", () => {
  const s = managedSummary(managed("cert-a", "rate limited"));
  expect(s).toMatchObject({ failing: true, label: "Renewal failing" });
  expect(s.detail).toContain("rate limited");
});
