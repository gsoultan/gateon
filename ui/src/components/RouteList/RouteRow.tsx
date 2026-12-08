// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Badge, Group, Stack, Table, Text, Tooltip, UnstyledButton } from "@mantine/core";
import { IconLock } from "@tabler/icons-react";
import { useRouteStats } from "../../hooks/useGateon";
import type { RouteProblem } from "../../hooks/useRouteProblems";
import type { Route } from "../../types/gateon";
import { RouteSparklineCell } from "../RouteSparklineCell";
import { StatusChip } from "../status";
import { RouteActions, type RouteHandlers } from "./RouteActions";
import { routeStatus, routeTotals } from "./routeStatus";
import classes from "./routeList.module.css";

const COUNT = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });

export const TYPE_LABEL: Record<Route["type"], string> = {
  http: "HTTP",
  grpc: "gRPC",
  graphql: "GraphQL",
  tcp: "TCP",
  udp: "UDP",
};

function errorRate(requests: number, errors: number): string {
  if (errors === 0) return "0%";
  const pct = (errors / requests) * 100;
  return pct > 0 && pct < 0.1 ? "<0.1%" : `${pct.toFixed(pct < 10 ? 1 : 0)}%`;
}

interface RouteRowProps {
  route: Route;
  problem?: RouteProblem;
  handlers: RouteHandlers;
  readOnly?: boolean;
}

/** One route. Every string in it is configuration the operator wrote, rendered as text. */
export function RouteRow({ route, problem, handlers, readOnly }: RouteRowProps) {
  const { data: targets } = useRouteStats(route.id);
  const status = routeStatus(route, problem, targets);
  const totals = routeTotals(targets);
  const name = route.name || route.id;
  const edit = readOnly ? undefined : () => handlers.onEdit?.(route);
  const policies = route.middlewares?.length ?? 0;

  return (
    <Table.Tr className={edit ? classes.clickable : undefined} onClick={edit} data-paused={route.disabled || undefined}>
      <Table.Td maw={340}>
        <Stack gap={2}>
          <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
            {edit ? (
              <UnstyledButton
                className={classes.name}
                onClick={(e) => {
                  e.stopPropagation();
                  edit();
                }}
              >
                {name}
              </UnstyledButton>
            ) : (
              <Text size="sm" fw={500} truncate>
                {name}
              </Text>
            )}
            <Badge size="xs" variant="default" radius="sm" style={{ flexShrink: 0 }}>
              {TYPE_LABEL[route.type] ?? route.type}
            </Badge>
          </Group>
          <Tooltip label={route.rule} disabled={!route.rule || route.rule.length < 48} multiline maw={420} openDelay={300}>
            <Text className={classes.rule} truncate>
              {/* The ID is what the API, the config file and the logs call the route. */}
              {route.name && route.name !== route.id ? `${route.id} · ` : ""}
              {route.rule || "No rule"}
            </Text>
          </Tooltip>
        </Stack>
      </Table.Td>
      <Table.Td>
        <Text size="sm" truncate maw={180}>
          {route.serviceId || "—"}
        </Text>
      </Table.Td>
      <Table.Td>
        <Text size="sm" c={route.entrypoints?.length ? undefined : "dimmed"} truncate maw={160}>
          {route.entrypoints?.length ? route.entrypoints.join(", ") : "All"}
        </Text>
      </Table.Td>
      <Table.Td>
        <Group gap={6} wrap="nowrap">
          <Text size="sm" c={policies ? undefined : "dimmed"}>
            {policies || "None"}
          </Text>
          {route.tls && (
            <Tooltip label="Route-level TLS settings">
              <IconLock size={14} color="var(--mantine-color-dimmed)" aria-label="Route-level TLS settings" />
            </Tooltip>
          )}
        </Group>
      </Table.Td>
      <Table.Td w={72}>
        <RouteSparklineCell routeId={route.id} />
      </Table.Td>
      <Table.Td ta="right">
        <Text size="sm">{totals ? COUNT.format(totals.requests) : "—"}</Text>
      </Table.Td>
      <Table.Td ta="right">
        <Text size="sm" c={totals && totals.errors > 0 ? "red" : undefined}>
          {totals ? errorRate(totals.requests, totals.errors) : "—"}
        </Text>
      </Table.Td>
      <Table.Td>
        <StatusChip state={status.state} label={status.label} reason={status.reason} />
      </Table.Td>
      {!readOnly && (
        <Table.Td w={44} onClick={(e) => e.stopPropagation()}>
          <RouteActions route={route} handlers={handlers} />
        </Table.Td>
      )}
    </Table.Tr>
  );
}
