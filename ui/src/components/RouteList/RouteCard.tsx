// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Badge, Group, Paper, Stack, Text, UnstyledButton } from "@mantine/core";
import { useRouteStats } from "../../hooks/useGateon";
import type { RouteProblem } from "../../hooks/useRouteProblems";
import type { Route } from "../../types/gateon";
import { StatusChip } from "../status";
import { RouteActions, type RouteHandlers } from "./RouteActions";
import { TYPE_LABEL } from "./RouteRow";
import { routeStatus } from "./routeStatus";
import classes from "./routeList.module.css";

interface RouteCardProps {
  route: Route;
  problem?: RouteProblem;
  handlers: RouteHandlers;
  readOnly?: boolean;
}

/** The phone layout of one route: name, status, rule and service. */
export function RouteCard({ route, problem, handlers, readOnly }: RouteCardProps) {
  const { data: targets } = useRouteStats(route.id);
  const status = routeStatus(route, problem, targets);
  const name = route.name || route.id;

  return (
    <Paper withBorder radius="lg" p="md">
      <Stack gap={8}>
        <Group justify="space-between" wrap="nowrap" gap="xs">
          <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
            {readOnly ? (
              <Text size="sm" fw={500} truncate>
                {name}
              </Text>
            ) : (
              <UnstyledButton className={classes.name} onClick={() => handlers.onEdit?.(route)}>
                {name}
              </UnstyledButton>
            )}
            <Badge size="xs" variant="default" radius="sm" style={{ flexShrink: 0 }}>
              {TYPE_LABEL[route.type] ?? route.type}
            </Badge>
          </Group>
          {!readOnly && <RouteActions route={route} handlers={handlers} />}
        </Group>
        <Text className={classes.rule} lineClamp={2} style={{ wordBreak: "break-all" }}>
          {route.rule || "No rule"}
        </Text>
        <Group justify="space-between" wrap="nowrap">
          <Text size="sm" c="dimmed" truncate>
            to {route.serviceId || "no service"}
          </Text>
          <StatusChip state={status.state} label={status.label} reason={status.reason} />
        </Group>
      </Stack>
    </Paper>
  );
}
