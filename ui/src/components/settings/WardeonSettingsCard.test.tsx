// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { describe, expect, mock, test } from "bun:test";
import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToString } from "react-dom/server";
import type { ReactElement } from "react";
import type { GlobalConfig } from "../../types/gateon";
import type { WardeonStatus } from "../../hooks/useSecurityPosture";

let role: string | null = null;
mock.module("../../store/useAuthStore", () => ({
  COOKIE_SESSION: "__cookie__",
  useAuthStore: (select: (s: { user: { role: string } | null }) => unknown) => select({ user: role ? { role } : null }),
}));
mock.module("../../services/client", () => ({ api: {} }));

const { ADMIN_ONLY_REASON } = await import("../../hooks/usePermissions");
const { WardeonSettingsCard, WardeonStatusSummary } = await import("./WardeonSettingsCard");

const as = (signedIn: string, ui: ReactElement) => {
  role = signedIn;
  return renderToString(
    <QueryClientProvider client={new QueryClient()}>
      <MantineProvider>{ui}</MantineProvider>
    </QueryClientProvider>,
  );
};
const noop = () => undefined;
const on: GlobalConfig = { wardeon: { enabled: true, url: "http://127.0.0.1:7880", token: "__STORED__" } };

describe("Wardeon settings", () => {
  test("the hub's fields show only while export is on", () => {
    expect(as("admin", <WardeonSettingsCard config={on} onChange={noop} />)).toContain("Hub URL");
    expect(as("admin", <WardeonSettingsCard config={{}} onChange={noop} />)).not.toContain("Hub URL");
  });

  test("an operator sees the settings read-only with the reason", () => {
    const html = as("operator", <WardeonSettingsCard config={on} onChange={noop} />);
    expect(html).toContain(ADMIN_ONLY_REASON);
    expect(as("admin", <WardeonSettingsCard config={on} onChange={noop} />)).not.toContain(ADMIN_ONLY_REASON);
  });

  test("a failing exporter says so, and its message stays text", () => {
    const st: WardeonStatus = {
      enabled: true,
      url: "http://127.0.0.1:7880",
      sender: "gateon@edge",
      queueSize: 2048,
      queued: 12,
      stats: { enqueued: 40, shipped: 28, dropped: 0, rejected: 0, failures: 3 },
      lastError: "<img src=x onerror=alert(1)>",
      lastErrorAt: "2026-12-28T12:00:05Z",
      lastShippedAt: "2026-12-28T12:00:00Z",
    };
    const html = as("admin", <WardeonStatusSummary st={st} />);
    expect(html).toContain("Failing");
    expect(html.replaceAll("<!-- -->", "")).toContain("28 sent · 12 of 2048 queued");
    expect(html).not.toContain("<img");
    const healthy = as("admin", <WardeonStatusSummary st={{ ...st, lastShippedAt: "2026-12-28T12:00:09Z" }} />);
    expect(healthy).toContain("Sending");
    expect(healthy).not.toContain("The last send failed");
  });
});
