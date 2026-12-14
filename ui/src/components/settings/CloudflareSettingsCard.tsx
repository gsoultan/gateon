// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Alert, Button, Card, Divider, Group, SimpleGrid, Stack, Table, Text, TextInput, ThemeIcon, Title } from "@mantine/core";
import { IconAlertCircle, IconCheck, IconCloud, IconPlugConnected } from "@tabler/icons-react";
import type { CloudflareConfig, GlobalConfig } from "../../types/gateon";
import { api } from "../../services/client";
import { getApiErrorMessage } from "../../hooks/useGateon";
import { useAdminOnlySetting } from "../../hooks/usePermissions";
import { StoredSecretInput } from "./StoredSecretInput";
import { AdminOnlyNote } from "./adminOnly/AdminOnlyNote";

/** The permissions the token needs, and what each is for (ADR 0115). */
const PERMISSIONS = [
  ["Zone · Zone · Read", "find the zone"],
  ["Zone · Zone Settings · Read", "check the SSL mode"],
  ["Zone · DNS · Edit", "create the record"],
  ["Zone · SSL and Certificates · Edit", "issue the certificate"],
] as const;

type TestResult = { ok: boolean; message: string };

interface CloudflareSettingsCardProps {
  config: GlobalConfig;
  onChange: (config: GlobalConfig) => void;
  disabled?: boolean;
}

/**
 * The Cloudflare API token publishing uses (ADR 0115). Administrator-only:
 * it can change DNS for every zone it is given.
 */
export function CloudflareSettingsCard({ config, onChange, disabled: formDisabled }: CloudflareSettingsCardProps) {
  const { disabled, locked } = useAdminOnlySetting(!!formDisabled);
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<TestResult | null>(null);
  const cf: CloudflareConfig = config.cloudflare || {};

  const update = (value: Partial<CloudflareConfig>) => {
    setResult(null);
    onChange({ ...config, cloudflare: { ...cf, ...value } });
  };

  // The saved token is tested, never the one on screen: it is not in the
  // browser to send.
  const runTest = async () => {
    setTesting(true);
    setResult(null);
    try {
      const res = await api.testCloudflareToken({});
      setResult({ ok: res.ok, message: res.message });
    } catch (e) {
      setResult({ ok: false, message: getApiErrorMessage(e) });
    } finally {
      setTesting(false);
    }
  };

  return (
    <Card withBorder radius="md" p="xl" shadow="sm">
      <Stack gap="lg">
        <Group wrap="nowrap" align="flex-start">
          <ThemeIcon size="xl" radius="md" variant="light" color="gray">
            <IconCloud size={24} />
          </ThemeIcon>
          <Stack gap={2}>
            <Title order={3}>Cloudflare</Title>
            <Text size="sm" c="dimmed">
              When an app you publish is on Cloudflare, Gateon uses this token to issue its certificate (Cloudflare
              Origin CA when proxied, Let's Encrypt over DNS-01 when DNS only) and create its DNS record. Without one,
              Gateon uses Let's Encrypt over HTTP-01, which needs port 80 to reach this gateway.
            </Text>
          </Stack>
        </Group>
        <AdminOnlyNote locked={locked} />
        <Divider />

        <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="lg" verticalSpacing="md">
          <StoredSecretInput
            label="API token"
            value={cf.apiToken}
            onChange={(apiToken) => update({ apiToken })}
            clearable
            placeholder="Paste a token, or $env:CLOUDFLARE_API_TOKEN"
            description="Stored on the gateway and never shown again."
            disabled={disabled}
          />
          <TextInput
            label="Account ID"
            description="Optional. Needed only for an account-owned token."
            value={cf.accountId || ""}
            onChange={(e) => update({ accountId: e.currentTarget.value.trim() })}
            disabled={disabled}
          />
        </SimpleGrid>

        <Stack gap="xs">
          <Text size="sm" fw={500}>
            Create a custom token, limited to your zones, with these permissions:
          </Text>
          <Table>
            <Table.Tbody>
              {PERMISSIONS.map(([permission, why]) => (
                <Table.Tr key={permission}>
                  <Table.Td>
                    <Text size="sm">{permission}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm" c="dimmed">
                      {why}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Stack>

        <Group justify="space-between" wrap="nowrap">
          <Text size="xs" c="dimmed">
            Save first: the test uses the saved token.
          </Text>
          <Button
            variant="light"
            leftSection={<IconPlugConnected size={16} />}
            onClick={runTest}
            loading={testing}
            disabled={disabled}
          >
            Test token
          </Button>
        </Group>
        {result && (
          <Alert
            color={result.ok ? "green" : "red"}
            icon={result.ok ? <IconCheck size={16} /> : <IconAlertCircle size={16} />}
            title={result.ok ? "Cloudflare accepted the token" : "The token did not work"}
          >
            {result.message}
          </Alert>
        )}
      </Stack>
    </Card>
  );
}
