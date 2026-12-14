// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from "bun:test";
import { create, toBinary, fromBinary } from "@bufbuild/protobuf";
import { CertificateSource } from "../../services/gen/gateon/v1/common_pb";
import { PublishRequestSchema, TlsVersionPolicy, CertificateKeyType } from "../../services/gen/gateon/v1/publish_pb";
import { EMPTY_FORM, domainError, hostOf, instanceAddress, serviceError, splitInstances, toPublishRequest } from "./publishRequest";

test("the host is read as the gateway reads it", () => {
  expect(hostOf(" https://App.Example.com:443/x?y ")).toBe("app.example.com");
  expect(hostOf("app.example.com.")).toBe("app.example.com");
});

test("a domain the gateway would refuse is caught as it is typed", () => {
  expect(domainError("")).toBe("");
  expect(domainError("app.example.com")).toBe("");
  expect(domainError("*.example.com")).not.toBe("");
  expect(domainError("10.0.0.1")).not.toBe("");
  expect(domainError("localhost")).not.toBe("");
});

test("instances take the shared port unless they name their own", () => {
  expect(instanceAddress("10.0.0.12", "8080")).toBe("10.0.0.12:8080");
  expect(instanceAddress("10.0.0.12:9000", "8080")).toBe("10.0.0.12:9000");
  expect(instanceAddress("fd00::1", "8080")).toBe("[fd00::1]:8080");
  expect(splitInstances("10.0.0.12\n10.0.0.13, 10.0.0.14")).toEqual(["10.0.0.12", "10.0.0.13", "10.0.0.14"]);
});

test("the service step says what is missing", () => {
  expect(serviceError({ ...EMPTY_FORM })).toMatch(/at least one/);
  expect(serviceError({ ...EMPTY_FORM, instances: ["10.0.0.12"] })).toMatch(/port/);
  expect(serviceError({ ...EMPTY_FORM, instances: ["10.0.0.12"], port: "8080" })).toBe("");
  expect(serviceError({ ...EMPTY_FORM, instances: ["10.0.0.12:8080"] })).toBe("");
  expect(serviceError({ ...EMPTY_FORM, serviceMode: "existing" })).toMatch(/Choose/);
});

test("the defaults are TLS 1.3 only, ECDSA, Automatic, proxied and Cloudflare only", () => {
  const req = create(PublishRequestSchema, toPublishRequest({ ...EMPTY_FORM, host: "App.example.com", instances: ["10.0.0.12", ""], port: "8080" }));
  const wire = fromBinary(PublishRequestSchema, toBinary(PublishRequestSchema, req));
  expect(wire.host).toBe("app.example.com");
  expect(wire.tlsVersions).toBe(TlsVersionPolicy.TLS13_ONLY);
  expect(wire.keyType).toBe(CertificateKeyType.ECDSA_P256);
  expect(wire.certificateSource).toBe(CertificateSource.AUTO);
  expect(wire.dnsOnly || wire.allowAnySource || wire.skipDnsRecord).toBe(false);
  expect(wire.upstreamTargets.map((t) => t.url)).toEqual(["10.0.0.12:8080"]);
});

test("mutual TLS is off by default and reaches the request when turned on", () => {
  const base = { ...EMPTY_FORM, host: "a.example.com", instances: ["10.0.0.12"], port: "8080" };
  expect(create(PublishRequestSchema, toPublishRequest(base)).mutualTls).toBe(false);
  const on = create(PublishRequestSchema, toPublishRequest({ ...base, mutualTls: true }));
  expect(fromBinary(PublishRequestSchema, toBinary(PublishRequestSchema, on)).mutualTls).toBe(true);
  expect(toPublishRequest({ ...base, mutualTls: true, serviceMode: "existing", existingServiceId: "s1" }).mutualTls).toBeUndefined();
});

test("an existing service sends no instances", () => {
  const req = toPublishRequest({ ...EMPTY_FORM, host: "a.example.com", serviceMode: "existing", existingServiceId: "s1", instances: ["10.0.0.1"] });
  expect(req.existingServiceId).toBe("s1");
  expect(req.upstreamTargets).toBeUndefined();
});
