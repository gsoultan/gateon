// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Accordion, Input, SegmentedControl, Stack, Switch, Text, TextInput } from "@mantine/core";
import { PublishProfile } from "../../services/gen/gateon/v1/publish_pb";
import { domainError, hostOf, type PublishForm } from "./publishRequest";

const PROFILES = [
  { value: String(PublishProfile.WEB_APP), label: "Web app" },
  { value: String(PublishProfile.API), label: "API" },
  { value: String(PublishProfile.MINIMAL), label: "Minimal" },
];

const PROFILE_HELP: Record<number, string> = {
  [PublishProfile.WEB_APP]: "WAF, security headers, a rate limit and compression.",
  [PublishProfile.API]: "WAF and a rate limit.",
  [PublishProfile.MINIMAL]: "No policies. Add them on the route later.",
};

interface StepProps {
  form: PublishForm;
  set: (patch: Partial<PublishForm>) => void;
}

/** Step 1: the domain the app is reached at, and how it is protected. */
export function DomainStep({ form, set }: StepProps) {
  const host = hostOf(form.host);
  return (
    <Stack gap="lg">
      <TextInput
        label="Domain"
        description="The name visitors type. Gateon finds out whether its zone is on Cloudflare when you review."
        placeholder="app.example.com"
        value={form.host}
        onChange={(e) => set({ host: e.currentTarget.value })}
        error={domainError(form.host) || undefined}
        data-autofocus
        required
      />
      <TextInput
        label="Path"
        description={`Optional. Only requests under this path on ${host || "the domain"} go to the app.`}
        placeholder="/"
        value={form.pathPrefix}
        onChange={(e) => set({ pathPrefix: e.currentTarget.value })}
      />
      <Input.Wrapper label="Protection" description={PROFILE_HELP[form.profile]}>
        <SegmentedControl
          fullWidth
          mt="xs"
          data={PROFILES}
          value={String(form.profile)}
          onChange={(v) => set({ profile: Number(v) as PublishProfile })}
        />
      </Input.Wrapper>
      <Input.Wrapper
        label="Certificate"
        description={
          form.certificate === "auto"
            ? "On Cloudflare: Cloudflare Origin CA when proxied, Let's Encrypt over DNS-01 when DNS only. Elsewhere: Let's Encrypt over HTTP-01."
            : "Let's Encrypt over HTTP-01; port 80 must reach this gateway."
        }
      >
        <SegmentedControl
          fullWidth
          mt="xs"
          data={[
            { value: "auto", label: "Automatic" },
            { value: "acme", label: "Let's Encrypt" },
          ]}
          value={form.certificate}
          onChange={(v) => set({ certificate: v as PublishForm["certificate"] })}
        />
      </Input.Wrapper>

      <Accordion variant="contained">
        <Accordion.Item value="more">
          <Accordion.Control>More: TLS versions, key type, DNS record, who may connect</Accordion.Control>
          <Accordion.Panel>
            <Stack gap="md">
              <Switch
                label="Also accept TLS 1.2"
                description="Off: TLS 1.3 only. Turn on for clients that cannot speak TLS 1.3."
                checked={form.tls12}
                onChange={(e) => set({ tls12: e.currentTarget.checked })}
              />
              <Switch
                label="Use an RSA key"
                description="Off: ECDSA P-256, smaller and faster. Turn on only for clients that need RSA."
                checked={form.rsa}
                onChange={(e) => set({ rsa: e.currentTarget.checked })}
              />
              <Switch
                label="Create the DNS record"
                description="On Cloudflare: Gateon creates the record pointing at this gateway."
                checked={!form.skipDnsRecord}
                onChange={(e) => set({ skipDnsRecord: !e.currentTarget.checked })}
              />
              <Switch
                label="Proxy through Cloudflare"
                description="Off: DNS only. Visitors connect to this gateway directly and get Let's Encrypt."
                checked={!form.dnsOnly}
                onChange={(e) => set({ dnsOnly: !e.currentTarget.checked })}
              />
              <Switch
                label="Accept only Cloudflare"
                description="Requires the origin-pull certificate Gateon uploads to this zone, so nobody can reach the app around Cloudflare or through another Cloudflare account."
                checked={!form.allowAnySource && !form.dnsOnly}
                disabled={form.dnsOnly}
                onChange={(e) => set({ allowAnySource: !e.currentTarget.checked })}
              />
              <Text size="xs" c="dimmed">
                The review shows exactly what each choice creates before anything changes.
              </Text>
            </Stack>
          </Accordion.Panel>
        </Accordion.Item>
      </Accordion>
    </Stack>
  );
}
