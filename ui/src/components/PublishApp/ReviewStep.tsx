// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Badge, Group, Paper, Skeleton, Stack, Text, ThemeIcon } from "@mantine/core";
import { IconAlertTriangle, IconCloud, IconWorld } from "@tabler/icons-react";
import { DnsProvider, type PublishPlan, type PublishStep, type ZoneDetection } from "../../services/gen/gateon/v1/publish_pb";
import { QueryError } from "../QueryError";

const ACTION_COLOR: Record<string, string> = { create: "blue", reuse: "gray", skip: "gray" };

/** Step 3: what publishing will do, in order. Nothing has changed yet. */
export function ReviewStep({
  plan,
  loading,
  error,
  onRetry,
}: {
  plan?: PublishPlan;
  loading: boolean;
  error: unknown;
  onRetry: () => void;
}) {
  if (loading) {
    return (
      <Stack gap="sm" aria-busy="true">
        <Skeleton height={72} radius="md" />
        <Skeleton height={240} radius="md" />
      </Stack>
    );
  }
  if (error) return <QueryError error={error} what="what publishing would do" onRetry={onRetry} />;
  if (!plan) return null;

  return (
    <Stack gap="md">
      <Text size="sm" c="dimmed">
        Gateon will do these steps in this order. Nothing has changed yet.
      </Text>
      {plan.zone && <ZoneCard zone={plan.zone} />}
      {plan.blockers.map((b) => (
        <Alert key={b} color="red" icon={<IconAlertTriangle size={16} />} title="This cannot be published yet">
          {b}
        </Alert>
      ))}
      {plan.warnings.map((w) => (
        <Alert key={w} color="yellow" icon={<IconAlertTriangle size={16} />}>
          {w}
        </Alert>
      ))}
      <StepList steps={plan.steps} />
      <Text size="xs" c="dimmed">
        If any step fails, Gateon removes what this publish created and tells you which step failed.
      </Text>
    </Stack>
  );
}

function ZoneCard({ zone }: { zone: ZoneDetection }) {
  const onCloudflare = zone.provider === DnsProvider.CLOUDFLARE;
  const title = onCloudflare
    ? `${zone.zoneName} is on Cloudflare`
    : zone.zoneName
      ? `${zone.zoneName} is not on Cloudflare`
      : "The domain's zone was not found";
  const detail = onCloudflare
    ? zone.zoneId
      ? "Gateon's token can see the zone, so it can issue the certificate and keep the record."
      : "Gateon's token cannot see this zone, so it can find it but not act on it. Add a token in Settings → Integrations → Cloudflare."
    : "Gateon will use Let's Encrypt. Create the DNS record at your DNS provider.";
  return (
    <Paper withBorder radius="md" p="md">
      <Group wrap="nowrap" align="flex-start">
        <ThemeIcon variant="light" color={onCloudflare ? "orange" : "gray"} radius="md">
          {onCloudflare ? <IconCloud size={18} /> : <IconWorld size={18} />}
        </ThemeIcon>
        <Stack gap={2}>
          <Text fw={600}>{title}</Text>
          <Text size="sm" c="dimmed">
            {detail}
          </Text>
        </Stack>
      </Group>
    </Paper>
  );
}

/** The plan's or the result's steps, numbered. Names and details come from the gateway as text, never markup. */
export function StepList({ steps }: { steps: PublishStep[] }) {
  if (steps.length === 0) {
    return (
      <Text size="sm" c="dimmed">
        Nothing to do.
      </Text>
    );
  }
  return (
    <Paper withBorder radius="md" p="md">
      <Stack gap="md" component="ol" style={{ listStyle: "none", margin: 0, padding: 0 }}>
        {steps.map((s, i) => (
          <Group key={`${s.kind}-${i}`} component="li" wrap="nowrap" align="flex-start" justify="space-between">
            <Group wrap="nowrap" align="flex-start" gap="sm">
              <Badge variant="default" circle>
                {i + 1}
              </Badge>
              <Stack gap={2}>
                <Text size="sm" fw={500}>
                  {s.name || s.kind}
                </Text>
                {s.detail && (
                  <Text size="xs" c="dimmed">
                    {s.detail}
                  </Text>
                )}
                {s.error && (
                  <Text size="xs" c="red">
                    {s.error}
                  </Text>
                )}
              </Stack>
            </Group>
            <Badge variant="light" color={s.outcome ? outcomeColor(s.outcome) : ACTION_COLOR[s.action] || "gray"}>
              {s.outcome ? s.outcome.replace(/_/g, " ") : s.action}
            </Badge>
          </Group>
        ))}
      </Stack>
    </Paper>
  );
}

function outcomeColor(outcome: string): string {
  if (outcome === "done") return "green";
  if (outcome === "rolled_back") return "gray";
  return "red";
}
