// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useOptimistic, useState, useTransition } from "react";
import { Box, Card, Center, Group, LoadingOverlay, Pagination, Skeleton, Stack, Table, Text } from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { IconRouteOff } from "@tabler/icons-react";
import { useRoutes } from "../../hooks/useGateon";
import { useIsMobile } from "../../hooks/useMobile";
import { useRouteProblems } from "../../hooks/useRouteProblems";
import { useTableDensity } from "../../hooks/useTableDensity";
import type { Route } from "../../types/gateon";
import { ConfirmDeleteModal } from "../ConfirmDelete";
import { RouteCard } from "./RouteCard";
import { RouteFilters, type RouteFilterValues } from "./RouteFilters";
import { RouteRow } from "./RouteRow";
import type { RouteHandlers } from "./RouteActions";
import classes from "./routeList.module.css";

const PAGE_SIZE = 10;
const INITIAL_FILTERS: RouteFilterValues = { search: "", host: "", path: "", type: "all", status: "all" };

interface RouteListProps {
  limit?: number;
  onEdit?: (route: Route) => void;
  onClone?: (route: Route) => void;
  onPause?: (route: Route) => void;
  onDelete?: (id: string) => void;
  readOnly?: boolean;
}

function useRouteQuery(filters: RouteFilterValues, page: number, limit?: number) {
  // Free text is debounced so a request does not fire per keystroke; the
  // inputs stay controlled by local state so focus is kept.
  const [search] = useDebouncedValue(filters.search, 300);
  const [host] = useDebouncedValue(filters.host, 300);
  const [path] = useDebouncedValue(filters.path, 300);
  return useRoutes({
    page: page - 1,
    pageSize: limit || PAGE_SIZE,
    search: search.trim() || undefined,
    type: filters.type !== "all" ? filters.type : undefined,
    host: host.trim() || undefined,
    path: path.trim() || undefined,
    status: filters.status !== "all" ? filters.status : undefined,
  });
}

function EmptyRoutes({ filtered }: { filtered: boolean }) {
  return (
    <Center py={48}>
      <Stack align="center" gap={6}>
        <IconRouteOff size={32} stroke={1.25} color="var(--mantine-color-dimmed)" />
        <Text fw={500}>{filtered ? "No routes match these filters" : "No routes yet"}</Text>
        <Text size="sm" c="dimmed">
          {filtered ? "Clear a filter to see more." : "A route sends matching requests to a service."}
        </Text>
      </Stack>
    </Center>
  );
}

const HEADERS = ["Route", "Service", "Listeners", "Policies", "Traffic", "Requests", "Errors", "Status"];
const RIGHT_ALIGNED = new Set(["Requests", "Errors"]);

export default function RouteList({ limit, onEdit, onClone, onDelete, onPause, readOnly }: RouteListProps) {
  const [filters, setFilters] = useState<RouteFilterValues>(INITIAL_FILTERS);
  const [page, setPage] = useState(1);
  const density = useTableDensity();
  // Routes that answer 503 or match nothing (OPS-N4), marked in the list.
  const { data: problems } = useRouteProblems();
  const isMobile = useIsMobile();
  const { data, isLoading, isFetching } = useRouteQuery(filters, page, limit);

  const [, startTransition] = useTransition();
  const [routes, removeOptimistic] = useOptimistic(data?.routes || [], (state, id: string) =>
    state.filter((r) => r.id !== id),
  );
  const totalCount = data?.totalCount ?? 0;

  // Delete always asks first, naming the route.
  const [pendingDelete, setPendingDelete] = useState<Route | null>(null);
  const confirmDelete = () => {
    if (!pendingDelete || !onDelete) return;
    const id = pendingDelete.id;
    setPendingDelete(null);
    startTransition(() => removeOptimistic(id));
    onDelete(id);
  };
  const handlers: RouteHandlers = { onEdit, onClone, onPause, onDelete: setPendingDelete };
  const changeFilters = (next: Partial<RouteFilterValues>) => {
    setFilters((f) => ({ ...f, ...next }));
    setPage(1);
  };
  const filtered = JSON.stringify(filters) !== JSON.stringify(INITIAL_FILTERS);

  if (isLoading) {
    return (
      <Card p={0}>
        <Stack gap="sm" p="md">
          <Skeleton h={34} />
          <Skeleton h={220} />
        </Stack>
      </Card>
    );
  }

  const body =
    routes.length === 0 ? (
      <EmptyRoutes filtered={filtered} />
    ) : isMobile ? (
      <Stack gap="sm" p="sm">
        {routes.map((route) => (
          <RouteCard key={route.id} route={route} problem={problems?.get(route.id)} handlers={handlers} readOnly={readOnly} />
        ))}
      </Stack>
    ) : (
      <Table.ScrollContainer minWidth={960}>
        <Table {...density}>
          <Table.Thead>
            <Table.Tr>
              {HEADERS.map((h) => (
                <Table.Th key={h} ta={RIGHT_ALIGNED.has(h) ? "right" : undefined}>
                  {h}
                </Table.Th>
              ))}
              {!readOnly && <Table.Th aria-label="Actions" />}
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {routes.map((route) => (
              <RouteRow key={route.id} route={route} problem={problems?.get(route.id)} handlers={handlers} readOnly={readOnly} />
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
    );

  return (
    <Card p={0}>
      {!limit && (
        <Box className={classes.toolbar}>
          <RouteFilters values={filters} searching={isFetching} onChange={changeFilters} />
        </Box>
      )}
      <Box pos="relative">
        <LoadingOverlay
          visible={isFetching && !isLoading}
          zIndex={5}
          overlayProps={{ backgroundOpacity: 0.1 }}
          loaderProps={{ size: "sm" }}
        />
        {body}
      </Box>
      {!limit && totalCount > 0 && (
        <Group justify="space-between" className={classes.footer}>
          <Text size="sm" c="dimmed">
            {totalCount} route{totalCount === 1 ? "" : "s"}
          </Text>
          {totalCount > PAGE_SIZE && (
            <Pagination total={Math.ceil(totalCount / PAGE_SIZE)} value={page} onChange={setPage} size="sm" />
          )}
        </Group>
      )}
      <ConfirmDeleteModal
        target={pendingDelete ? { kind: "route", name: pendingDelete.name || pendingDelete.id, id: pendingDelete.id } : null}
        consequence="Requests it matched will no longer be routed."
        onCancel={() => setPendingDelete(null)}
        onConfirm={confirmDelete}
      />
    </Card>
  );
}
