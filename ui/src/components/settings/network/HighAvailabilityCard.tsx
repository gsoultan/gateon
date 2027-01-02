// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Card, Title, Text, Stack, TextInput, NumberInput, Group, Switch, TagsInput } from "@mantine/core";
import { IconServer } from "@tabler/icons-react";
import type { HaConfig } from "../../../types/gateon";
import { StoredSecretInput } from "../StoredSecretInput";

interface HighAvailabilityCardProps {
  ha: HaConfig | undefined;
  onChange: (ha: HaConfig) => void;
  disabled: boolean;
}

const DEFAULTS: HaConfig = { priority: 100, virtualRouterId: 51, advertInt: 1 };

/** A password no one guesses: 32 characters, 160 random bits. */
function generatePassword(): string {
  const letters = "abcdefghijklmnopqrstuvwxyz234567";
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (byte) => letters[byte % letters.length]).join("");
}

// Gateways that share an IP address, and what they tell each other.
export function HighAvailabilityCard({ ha, onChange, disabled }: HighAvailabilityCardProps) {
  const change = (part: Partial<HaConfig>) => onChange({ ...DEFAULTS, ...ha, ...part });
  return (
    <Card withBorder shadow="sm" radius="md">
      <Stack gap="md">
        <Group justify="space-between">
          <Group gap="xs">
            <IconServer color="var(--mantine-color-teal-filled)" />
            <Title order={3}>High Availability</Title>
          </Group>
          <Switch
            label="Enable HA"
            checked={ha?.enabled || false}
            onChange={(e) => change({ enabled: e.currentTarget.checked })}
            disabled={disabled}
          />
        </Group>
        <Text size="sm" c="dimmed">
          Several gateways on one network share an IP address, and one of them holds it. When that one is gone, the next
          takes the address within a few seconds. Each gateway needs the Linux capabilities NET_ADMIN and NET_RAW.
          Gateways on one PostgreSQL database share routes, services, middlewares and firewall rules. These settings
          pages belong to the gateway you are signed in to: set the others the same.
        </Text>

        {ha?.enabled && (
          <Stack gap="sm">
            <StoredSecretInput
              label="Cluster password"
              description="The same on every gateway, 16 characters or more. Whoever knows it can take the address and have clients blocked."
              value={ha.authPass}
              onChange={(authPass) => change({ authPass })}
              generate={generatePassword}
              disabled={disabled}
              required
            />
            <TagsInput
              label="Virtual IPs"
              description="The shared addresses with their network's length. Press Enter after each."
              placeholder="192.168.1.100/24"
              value={ha.virtualIps || []}
              onChange={(virtualIps) => change({ virtualIps })}
              disabled={disabled}
            />
            <Group grow align="flex-start">
              <TextInput
                label="Network Interface"
                description="Where the addresses are. GATEON_HA_INTERFACE goes first."
                placeholder="eth0"
                value={ha.interface || ""}
                onChange={(e) => change({ interface: e.currentTarget.value })}
                disabled={disabled}
              />
              <NumberInput
                label="Priority"
                description="The highest holds the addresses. GATEON_HA_PRIORITY goes first."
                min={1}
                max={255}
                value={ha.priority || DEFAULTS.priority}
                onChange={(v) => change({ priority: Number(v) })}
                disabled={disabled}
              />
            </Group>
            <Group grow align="flex-start">
              <NumberInput
                label="Virtual Router ID"
                description="Another one for each group of gateways on a network."
                min={1}
                max={255}
                value={ha.virtualRouterId || DEFAULTS.virtualRouterId}
                onChange={(v) => change({ virtualRouterId: Number(v) })}
                disabled={disabled}
              />
              <NumberInput
                label="Heartbeat (seconds)"
                description="After three that are missing, the next gateway takes over."
                min={1}
                max={60}
                value={ha.advertInt || DEFAULTS.advertInt}
                onChange={(v) => change({ advertInt: Number(v) })}
                disabled={disabled}
              />
            </Group>
            <Switch
              label="Share client reputation (gossip)"
              description="A client that one gateway turns away or trusts less is treated so by all of them."
              checked={ha.enableGossip || false}
              onChange={(e) => change({ enableGossip: e.currentTarget.checked })}
              disabled={disabled}
            />
            {ha.enableGossip && (
              <>
                <TagsInput
                  label="Other gateways"
                  description="One that is there is enough: they tell each other of the rest. Press Enter after each."
                  placeholder="10.0.0.2 or gateway-2:7946"
                  value={ha.gossipPeers || []}
                  onChange={(gossipPeers) => change({ gossipPeers })}
                  disabled={disabled}
                />
                <Group grow align="flex-start">
                  <TextInput
                    label="Gossip address"
                    description="Empty for the network interface's own."
                    placeholder="10.0.0.1"
                    value={ha.gossipBindAddr || ""}
                    onChange={(e) => change({ gossipBindAddr: e.currentTarget.value })}
                    disabled={disabled}
                  />
                  <NumberInput
                    label="Gossip port (UDP)"
                    min={1}
                    max={65535}
                    value={ha.gossipBindPort || 7946}
                    onChange={(v) => change({ gossipBindPort: Number(v) })}
                    disabled={disabled}
                  />
                </Group>
              </>
            )}
          </Stack>
        )}
      </Stack>
    </Card>
  );
}
