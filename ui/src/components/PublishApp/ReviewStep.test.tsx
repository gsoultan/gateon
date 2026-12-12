// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, mock, test } from "bun:test";
import { MantineProvider } from "@mantine/core";
import { create } from "@bufbuild/protobuf";
import { renderToString } from "react-dom/server";
import {
  DnsProvider,
  PublishPlanSchema,
  PublishResultSchema,
} from "../../services/gen/gateon/v1/publish_pb";

// The error state reaches hooks/api, which builds the Connect client from
// window.location at import; there is no window under bun:test.
mock.module("../../services/client", () => ({ api: {} }));

const { ReviewStep } = await import("./ReviewStep");
const { DoneStep } = await import("./DoneStep");

const wrap = (node: React.ReactNode) => renderToString(<MantineProvider>{node}</MantineProvider>);

// Step names and details echo what the operator typed and what Cloudflare
// returned; they are text, never markup.
test("the plan's steps are shown in order, as text", () => {
  const plan = create(PublishPlanSchema, {
    zone: { provider: DnsProvider.CLOUDFLARE, zoneName: "example.com", zoneId: "z1" },
    steps: [
      { kind: "certificate", action: "create", name: "Cloudflare Origin CA certificate for app.example.com" },
      { kind: "route", action: "create", name: "<img src=x onerror=alert(1)>" },
    ],
    warnings: ["Trust Cloudflare headers is off."],
    planHash: "h",
  });
  const html = wrap(<ReviewStep plan={plan} loading={false} error={null} onRetry={() => {}} />);
  expect(html).toContain("example.com is on Cloudflare");
  expect(html).toContain("Trust Cloudflare headers is off.");
  expect(html.indexOf("Origin CA certificate")).toBeLessThan(html.indexOf("&lt;img"));
  expect(html).not.toContain("<img src=x");
});

test("a failed publish says what was undone, and links only an https URL", () => {
  const failed = create(PublishResultSchema, { ok: false, rolledBack: true, error: "creating the DNS record: refused" });
  const html = wrap(<DoneStep result={failed} />);
  expect(html).toContain("Not published");
  expect(html).toContain("removed what this publish had created");

  const odd = create(PublishResultSchema, { ok: true, url: "javascript:alert(1)" });
  expect(wrap(<DoneStep result={odd} />)).not.toContain('href="javascript');
  const ok = create(PublishResultSchema, { ok: true, url: "https://app.example.com" });
  expect(wrap(<DoneStep result={ok} />)).toContain('href="https://app.example.com"');
});
