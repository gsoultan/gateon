// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { describe, expect, test } from "bun:test";
import { HealthCheckType } from "../types/gateon";
import { healthCheckBehaviour, healthCheckProblem, pastedTargets, showsWeights, weightsToSave } from "./serviceFormRules";

describe("target weights", () => {
  test("are offered where the balancer reads them: round robin (the default) and weighted", () => {
    expect(showsWeights("roundRobin", "http")).toBe(true);
    expect(showsWeights(undefined, "grpc")).toBe(true);
    expect(showsWeights("weightedRoundRobin", "http")).toBe(true);
    expect(showsWeights("leastConn", "http")).toBe(false);
    expect(showsWeights("roundRobin", "tcp")).toBe(false);
  });

  test("are saved as set where read, and as 1 where the gateway would refuse differing ones", () => {
    const targets = [{ url: "a", weight: 1 }, { url: "b", weight: 6 }];
    expect(weightsToSave(targets, "roundRobin", "http").map((t) => t.weight)).toEqual([1, 6]);
    expect(weightsToSave(targets, "leastConn", "http").map((t) => t.weight)).toEqual([1, 1]);
    expect(weightsToSave(targets, "roundRobin", "udp").map((t) => t.weight)).toEqual([1, 1]);
  });
});

describe("health check", () => {
  test("an explicit HTTP check without a path is refused, as the gateway refuses it", () => {
    expect(healthCheckProblem(HealthCheckType.HEALTH_CHECK_TYPE_HTTP, " ")).toContain("needs a path");
    expect(healthCheckProblem(HealthCheckType.HEALTH_CHECK_TYPE_HTTP, "/healthz")).toBeNull();
    expect(healthCheckProblem(HealthCheckType.HEALTH_CHECK_TYPE_UNSPECIFIED, "")).toBeNull();
  });

  // The form used to say "Leave empty to disable health checks", and with
  // nothing checked a dead backend stayed in rotation reading as healthy.
  test("the default, with no path, says it connects to each target", () => {
    expect(healthCheckBehaviour(HealthCheckType.HEALTH_CHECK_TYPE_UNSPECIFIED, "", "http")).toContain("TCP connection");
    expect(healthCheckBehaviour(HealthCheckType.HEALTH_CHECK_TYPE_UNSPECIFIED, "/hz", "http")).toContain("GET /hz");
    expect(healthCheckBehaviour(HealthCheckType.HEALTH_CHECK_TYPE_TCP, "/hz", "http")).toContain("TCP connection");
    expect(healthCheckBehaviour(HealthCheckType.HEALTH_CHECK_TYPE_UNSPECIFIED, "", "grpc")).toContain("gRPC health");
  });
});

describe("pasted targets", () => {
  test("bare addresses take the shared port and the backend's scheme", () => {
    expect(pastedTargets("10.0.0.12\n10.0.0.13:9000, fd00::1", "8080", "http", "http")).toEqual({
      urls: ["http://10.0.0.12:8080", "http://10.0.0.13:9000", "http://[fd00::1]:8080"],
      error: null,
    });
  });

  test("gRPC over TLS, plaintext gRPC and TCP write what the form writes", () => {
    expect(pastedTargets("a:1", "", "grpc", "h2").urls).toEqual(["h2://a:1"]);
    expect(pastedTargets("a:1", "", "grpc", undefined).urls).toEqual(["h2c://a:1"]);
    expect(pastedTargets("a:1", "", "http", "https").urls).toEqual(["https://a:1"]);
    expect(pastedTargets("db1", "5432", "tcp", undefined).urls).toEqual(["db1:5432"]);
  });

  test("an address with no port and no shared port refuses the whole list", () => {
    const r = pastedTargets("10.0.0.12:80\n10.0.0.13", "", "http", "http");
    expect(r.urls).toEqual([]);
    expect(r.error).toContain("port");
  });

  test("a port outside 1 to 65535 is refused", () => {
    expect(pastedTargets("a", "70000", "http", "http").error).not.toBeNull();
    expect(pastedTargets("a", "0", "http", "http").error).not.toBeNull();
    expect(pastedTargets("a", "80x", "http", "http").error).not.toBeNull();
  });
});
