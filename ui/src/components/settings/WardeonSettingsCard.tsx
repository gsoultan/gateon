// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Badge, Card, Divider, Group, Loader, SimpleGrid, Stack, Switch, Text, TextInput, ThemeIcon, Title } from "@mantine/core";
import { IconAlertCircle, IconBroadcast } from "@tabler/icons-react";
import type { GlobalConfig, WardeonConfig } from "../../types/gateon";
import { useSecurityPosture, type WardeonBlockingStatus, type WardeonStatus } from "../../hooks/useSecurityPosture";
import { useAdminOnlySetting } from "../../hooks/usePermissions";
import { StoredSecretInput } from "./StoredSecretInput";
import { AdminOnlyNote } from "./adminOnly/AdminOnlyNote";

interface WardeonSettingsCardProps {
  config: GlobalConfig;
  onChange: (config: GlobalConfig) => void;
  disabled?: boolean;
}

/**
 * Where the gateway sends its security events for a Wardeon hub (ADR 0116).
 * Administrator-only: it decides where every recorded attack goes, and the
 * token sent with it.
 */
export function WardeonSettingsCard({ config, onChange, disabled: formDisabled }: WardeonSettingsCardProps) {
  const { disabled, locked } = useAdminOnlySetting(!!formDisabled);
  const w: WardeonConfig = config.wardeon || {};

  const update = (value: Partial<WardeonConfig>) => onChange({ ...config, wardeon: { ...w, ...value } });

  return (
    <Card withBorder radius="md" p="xl" shadow="sm">
      <Stack gap="lg">
        <Group justify="space-between" wrap="nowrap" align="flex-start">
          <Group wrap="nowrap" align="flex-start">
            <ThemeIcon size="xl" radius="md" variant="light" color="gray">
              <IconBroadcast size={24} />
            </ThemeIcon>
            <Stack gap={2}>
              <Title order={3}>Wardeon</Title>
              <Text size="sm" c="dimmed">
                Send every recorded threat and correlated incident to a Wardeon hub, in batches. Requests never wait
                for the hub: when it is slow or down, events queue up to a limit and the rest are dropped and counted.
              </Text>
            </Stack>
          </Group>
          <Switch
            checked={!!w.enabled}
            onChange={(e) => update({ enabled: e.currentTarget.checked })}
            aria-label="Send security events to Wardeon"
            disabled={disabled}
            size="lg"
          />
        </Group>
        <AdminOnlyNote locked={locked} />

        {w.enabled && (
          <>
            <Divider />
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="lg" verticalSpacing="md">
              <TextInput
                label="Hub URL"
                placeholder="http://127.0.0.1:7880"
                description="https://, or http:// to this host's loopback when a token is set."
                value={w.url || ""}
                onChange={(e) => update({ url: e.currentTarget.value.trim() })}
                required
                disabled={disabled}
              />
              <StoredSecretInput
                label="Token"
                value={w.token}
                onChange={(token) => update({ token })}
                clearable={!w.mayBlock}
                required={!!w.mayBlock}
                placeholder={w.mayBlock ? "Paste a token, or $env:WARDEON_TOKEN" : "Optional. Paste a token, or $env:WARDEON_TOKEN"}
                description="Sent as a bearer token. Stored on the gateway and never shown again."
                disabled={disabled}
              />
              <TextInput
                label="Sender name"
                placeholder="gateon@<host name>"
                description="How the hub names this gateway. Empty uses the host name."
                value={w.sender || ""}
                onChange={(e) => update({ sender: e.currentTarget.value })}
                maxLength={128}
                disabled={disabled}
              />
            </SimpleGrid>

            <Group justify="space-between" wrap="nowrap" align="flex-start">
              <Stack gap={2}>
                <Text fw={500}>Let the hub block addresses</Text>
                <Text size="xs" c="dimmed">
                  Someone at the hub, or one of its playbooks, can then block an address on every entrypoint and route
                  for up to 31 days. Each block is listed under Security, Blocks, IP Mitigations, where you can allow the
                  address again. Proxies in front, backends and GATEON_MITIGATION_ALLOWLIST are never blocked. Needs the
                  token: the key the hub gave for this sender name.
                </Text>
              </Stack>
              <Switch
                checked={!!w.mayBlock}
                onChange={(e) => update({ mayBlock: e.currentTarget.checked })}
                aria-label="Let the hub block addresses"
                disabled={disabled}
              />
            </Group>
            <WardeonExportStatus />
          </>
        )}
      </Stack>
    </Card>
  );
}

/** What the exporter in force is doing now, from the security posture report. */
function WardeonExportStatus() {
  const { data, isLoading, isError } = useSecurityPosture(30000);

  if (isLoading) {
    return (
      <Group gap="xs">
        <Loader size="xs" />
        <Text size="sm" c="dimmed">
          Checking the exporter…
        </Text>
      </Group>
    );
  }
  if (isError || !data) {
    return (
      <Text size="sm" c="dimmed">
        The exporter's status could not be read.
      </Text>
    );
  }
  const st = data.wardeon;
  if (!st?.enabled) {
    return (
      <Text size="sm" c="dimmed">
        Not sending yet. Save to start: the change applies without a restart.
      </Text>
    );
  }
  return <WardeonStatusSummary st={st} />;
}

export function WardeonStatusSummary({ st }: { st: WardeonStatus }) {
  const { shipped, dropped, rejected, failures } = st.stats;
  // Compared as times: RFC 3339 strings with trimmed fractions do not sort.
  const failing = !!st.lastErrorAt && (!st.lastShippedAt || Date.parse(st.lastErrorAt) > Date.parse(st.lastShippedAt));
  return (
    <Stack gap="xs">
      <Group gap="xs">
        <Badge color={failing ? "red" : "grape"} variant="light">
          {failing ? "Failing" : "Sending"}
        </Badge>
        <Text size="sm">
          {shipped} sent · {st.queued} of {st.queueSize} queued · {dropped} dropped · {rejected} refused · {failures} failed
          calls
        </Text>
      </Group>
      <Text size="xs" c="dimmed">
        To {st.url} as {st.sender}
      </Text>
      {failing && st.lastError && (
        <Alert color="red" icon={<IconAlertCircle size={16} />} title="The last send failed">
          {st.lastError}
        </Alert>
      )}
      {st.blocking?.enabled && <WardeonBlockingSummary st={st.blocking} />}
    </Stack>
  );
}

/** How the hub blocks addresses here (ADR 0117). */
function WardeonBlockingSummary({ st }: { st: WardeonBlockingStatus }) {
  const failing = !!st.lastErrorAt && (!st.lastAnswerAt || Date.parse(st.lastErrorAt) > Date.parse(st.lastAnswerAt));
  return (
    <>
      <Group gap="xs">
        <Badge color={failing ? "red" : "grape"} variant="light">
          {failing ? "Failing" : "May block"}
        </Badge>
        <Text size="sm">
          {st.standing} blocked now · {st.blocked} since start · {st.refused} not done
        </Text>
      </Group>
      {failing && st.lastError && (
        <Alert color="red" icon={<IconAlertCircle size={16} />} title="The hub cannot block addresses here now">
          {st.lastError}
        </Alert>
      )}
    </>
  );
}
