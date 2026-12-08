// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { memo, useState, useMemo, useEffect } from "react";
import { Table, Text, Paper, Group, Box, Progress, Pagination } from "@mantine/core";
import { getCountryFlag, formatBytes, safeToFixed, safeToLocaleString } from "../../utils/format";
import { useTableDensity } from "../../hooks/useTableDensity";

const PAGE_SIZE = 10;

interface CountryMetric {
  group: string;
  name?: string;
  requests: number;
}

interface CountryTrafficTableProps {
  title: string;
  subtitle: string;
  data: CountryMetric[];
  totalRequests: number;
  isBandwidth?: boolean;
}

export const CountryTrafficTable = memo(function CountryTrafficTable({
  title,
  subtitle,
  data,
  totalRequests,
  isBandwidth = false,
}: CountryTrafficTableProps) {
  const density = useTableDensity();
  const [page, setPage] = useState(1);

  const total = data?.length ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [total, totalPages, page]);

  const paginated = useMemo(
    () => (data ?? []).slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE),
    [data, page],
  );

  if (!data || data.length === 0) {
    return (
      <Paper p="md" radius="md" withBorder>
        <Text size="sm" fw={600}>
          {title}
        </Text>
        <Text size="xs" c="dimmed" mb="sm">
          {subtitle}
        </Text>
        <Text size="sm" c="dimmed" ta="center" py="xl">
          No data available.
        </Text>
      </Paper>
    );
  }

  const rows = paginated.map((m) => {
    const percentage =
      totalRequests > 0 ? (m.requests / totalRequests) * 100 : 0;
    return (
      <Table.Tr key={m.group}>
        <Table.Td>
          <Group gap="xs">
            <Text size="lg">{getCountryFlag(m.group)}</Text>
            <Box>
              <Text size="sm" fw={500}>
                {m.name || m.group}
              </Text>
              {m.name && (
                <Text size="xs" c="dimmed" style={{ lineHeight: 1 }}>
                  {m.group}
                </Text>
              )}
            </Box>
          </Group>
        </Table.Td>
        <Table.Td>
          <Box style={{ width: "100%" }}>
            <Group justify="space-between" mb={2}>
              <Text size="xs" fw={600}>
                {isBandwidth
                  ? formatBytes(m.requests)
                  : `${safeToLocaleString(m.requests)} req`}
              </Text>
              <Text size="xs" c="dimmed">
                {safeToFixed(percentage, 1)}%
              </Text>
            </Group>
            <Progress value={percentage} size="xs" radius="xl" color="brand" />
          </Box>
        </Table.Td>
      </Table.Tr>
    );
  });

  return (
    <Paper p="md" radius="md" withBorder>
      <Text size="sm" fw={600}>
        {title}
      </Text>
      <Text size="xs" c="dimmed" mb="md">
        {subtitle}
      </Text>
      <Table {...density}>
        <Table.Tbody>{rows}</Table.Tbody>
      </Table>

      {total > PAGE_SIZE && (
        <Group justify="center" mt="md">
          <Pagination total={totalPages} value={page} onChange={setPage} size="sm" radius="md" />
        </Group>
      )}
    </Paper>
  );
});
