// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Suspense, lazy } from "react";
import { Card, Group, Progress, SimpleGrid, Skeleton, Stack, Table, Text } from "@mantine/core";
import { useDiagnostics } from "../../hooks/useDiagnostics";
import type { HeavyHitter, LabeledCount } from "../../types/metrics";

// Leaflet is the heavy chunk; it loads only when this view opens.
const AnomalyMap = lazy(() => import("../Diagnostics/AnomalyMap"));

const COUNT = new Intl.NumberFormat();
const TOP = 10;

/** The gateway files a threat it could not locate under XX. */
function countryLabel(label: string): string {
  return !label || label === "XX" ? "Unknown location" : label;
}

function CountryList({ countries }: { countries: LabeledCount[] }) {
  if (countries.length === 0) {
    return (
      <Text size="sm" c="dimmed" py="lg" ta="center">
        No threat has been located to a country yet. Sources are located only when GeoIP is set up.
      </Text>
    );
  }
  const top = [...countries].sort((a, b) => b.value - a.value).slice(0, TOP);
  const max = top[0]?.value || 1;
  return (
    <Stack gap={10}>
      {top.map((c) => (
        <Stack key={c.label} gap={4}>
          <Group justify="space-between" gap="xs" wrap="nowrap">
            <Text size="sm" truncate c={c.label === "XX" ? "dimmed" : undefined}>
              {countryLabel(c.label)}
            </Text>
            <Text size="sm" c="dimmed">
              {COUNT.format(c.value)}
            </Text>
          </Group>
          <Progress value={(c.value / max) * 100} size={4} color="red" aria-hidden />
        </Stack>
      ))}
    </Stack>
  );
}

function HeavyHitters({ hitters }: { hitters: HeavyHitter[] }) {
  if (hitters.length === 0) {
    return (
      <Text size="sm" c="dimmed" py="lg" ta="center">
        No network stands out from the rest of the traffic.
      </Text>
    );
  }
  return (
    <Table>
      <Table.Thead>
        <Table.Tr>
          <Table.Th>Network</Table.Th>
          <Table.Th ta="right">Requests</Table.Th>
          <Table.Th ta="right">Share</Table.Th>
        </Table.Tr>
      </Table.Thead>
      <Table.Tbody>
        {hitters.slice(0, TOP).map((h) => (
          <Table.Tr key={h.network}>
            <Table.Td ff="monospace" fz="sm">
              {h.network}
            </Table.Td>
            <Table.Td ta="right">{COUNT.format(h.count)}</Table.Td>
            <Table.Td ta="right">{h.percentage.toFixed(1)}%</Table.Td>
          </Table.Tr>
        ))}
      </Table.Tbody>
    </Table>
  );
}

interface AttackSourcesViewProps {
  countries: LabeledCount[] | null | undefined;
  hitters: HeavyHitter[] | null | undefined;
}

/**
 * Where attacks come from: located anomalies on a map, threats counted by
 * country, and the networks sending the most traffic. All three are the
 * gateway's own numbers; every label is rendered as text.
 */
export function AttackSourcesView({ countries, hitters }: AttackSourcesViewProps) {
  const { data, isLoading } = useDiagnostics();
  return (
    <Stack gap="md">
      {isLoading ? (
        <Skeleton h={400} radius="lg" />
      ) : (
        <Suspense fallback={<Skeleton h={400} radius="lg" />}>
          <AnomalyMap anomalies={data?.anomalies ?? []} />
        </Suspense>
      )}
      <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
        <Card>
          <Text fw={600}>Threats by country</Text>
          <Text size="sm" c="dimmed" mb="md">
            Where detected threats were located, most first.
          </Text>
          <CountryList countries={countries ?? []} />
        </Card>
        <Card>
          <Text fw={600}>Heaviest sources</Text>
          <Text size="sm" c="dimmed" mb="md">
            Networks sending the largest share of all requests.
          </Text>
          <HeavyHitters hitters={hitters ?? []} />
        </Card>
      </SimpleGrid>
    </Stack>
  );
}
