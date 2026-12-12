// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import type { MessageInitShape } from "@bufbuild/protobuf";
import { CertificateSource } from "../../services/gen/gateon/v1/common_pb";
import {
  CertificateKeyType,
  PublishProfile,
  type PublishRequestSchema,
  TlsVersionPolicy,
} from "../../services/gen/gateon/v1/publish_pb";

export type PublishRequestInit = MessageInitShape<typeof PublishRequestSchema>;

/** How the app is reached, as the wizard offers it (ADR 0115, section 2b). */
export const PROTOCOLS = [
  { value: "http", label: "HTTP" },
  { value: "https", label: "HTTPS" },
  { value: "h2c", label: "gRPC" },
  { value: "h2", label: "gRPC over TLS" },
] as const;

export type Protocol = (typeof PROTOCOLS)[number]["value"];

/** Everything the wizard asks, before it becomes a PublishRequest. */
export type PublishForm = {
  host: string;
  pathPrefix: string;
  profile: PublishProfile;
  certificate: "auto" | "acme";
  tls12: boolean;
  rsa: boolean;
  dnsOnly: boolean;
  allowAnySource: boolean;
  skipDnsRecord: boolean;
  serviceMode: "new" | "existing";
  existingServiceId: string;
  protocol: Protocol;
  port: string;
  instances: string[];
  healthCheckPath: string;
  serviceName: string;
  loadBalancerPolicy: string;
};

export const EMPTY_FORM: PublishForm = {
  host: "",
  pathPrefix: "",
  profile: PublishProfile.WEB_APP,
  certificate: "auto",
  tls12: false,
  rsa: false,
  dnsOnly: false,
  allowAnySource: false,
  skipDnsRecord: false,
  serviceMode: "new",
  existingServiceId: "",
  protocol: "http",
  port: "",
  instances: [""],
  healthCheckPath: "",
  serviceName: "",
  loadBalancerPolicy: "round_robin",
};

/** The host as the gateway will read it: no scheme, path, port or trailing dot. */
export function hostOf(input: string): string {
  let h = input.trim().toLowerCase();
  h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  h = h.split(/[/?#]/)[0];
  h = h.replace(/:\d+$/, "").replace(/\.$/, "");
  return h;
}

const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;

/** Why the domain cannot be published, or "" when it can. The gateway checks again. */
export function domainError(input: string): string {
  const h = hostOf(input);
  if (!h) return "";
  if (h.includes("*")) return "A wildcard cannot be published; name the host, e.g. app.example.com.";
  if (/^\d+(\.\d+){3}$/.test(h)) return "Publish a domain name, not an IP address.";
  if (!HOST.test(h)) return "That is not a domain name, e.g. app.example.com.";
  return "";
}

/** Splits pasted text into one instance per line, comma or space. */
export function splitInstances(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Whether an instance names its own port: "10.0.0.12:9000" or "[fd00::1]:9000", not a bare "fd00::1". */
export function hasOwnPort(instance: string): boolean {
  const i = instance.trim();
  return /^\[.*\]:\d+$/.test(i) || (/:\d+$/.test(i) && i.indexOf(":") === i.lastIndexOf(":"));
}

/** An instance with the shared port, unless it names its own. */
export function instanceAddress(instance: string, port: string): string {
  const i = instance.trim();
  if (hasOwnPort(i)) return i;
  const host = i.includes(":") && !i.startsWith("[") ? `[${i}]` : i;
  return port.trim() ? `${host}:${port.trim()}` : host;
}

/** Why the service cannot be published yet, or "" when it can. */
export function serviceError(f: PublishForm): string {
  if (f.serviceMode === "existing") return f.existingServiceId ? "" : "Choose a service.";
  const instances = f.instances.filter((i) => i.trim());
  if (instances.length === 0) return "Add the address of at least one instance.";
  const port = Number(f.port);
  const needsPort = instances.some((i) => !hasOwnPort(i));
  if (needsPort && !(Number.isInteger(port) && port > 0 && port < 65536)) return "Enter the port your app listens on.";
  return "";
}

/** The PublishRequest for the wizard's answers. */
export function toPublishRequest(f: PublishForm): PublishRequestInit {
  const req: PublishRequestInit = {
    host: hostOf(f.host),
    pathPrefix: f.pathPrefix.trim(),
    profile: f.profile,
    certificateSource: f.certificate === "acme" ? CertificateSource.ACME_HTTP01 : CertificateSource.AUTO,
    tlsVersions: f.tls12 ? TlsVersionPolicy.TLS12_AND_13 : TlsVersionPolicy.TLS13_ONLY,
    keyType: f.rsa ? CertificateKeyType.RSA_2048 : CertificateKeyType.ECDSA_P256,
    dnsOnly: f.dnsOnly,
    allowAnySource: f.allowAnySource,
    skipDnsRecord: f.skipDnsRecord,
    upstreamProtocol: f.protocol,
  };
  if (f.serviceMode === "existing") {
    req.existingServiceId = f.existingServiceId;
    return req;
  }
  req.upstreamTargets = f.instances
    .filter((i) => i.trim())
    .map((i) => ({ url: instanceAddress(i, f.port), weight: 1 }));
  req.healthCheckPath = f.healthCheckPath.trim();
  req.serviceName = f.serviceName.trim();
  req.loadBalancerPolicy = f.loadBalancerPolicy;
  return req;
}
