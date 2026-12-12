// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Suspense, lazy, useCallback, useState } from "react";
import { Card, Text, Stack, Group, Button,  Skeleton, Box } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { IconPlus, IconWorldUpload } from "@tabler/icons-react";
import { apiFetch, getApiErrorMessage } from "../hooks/useGateon";
import { usePermissions } from "../hooks/usePermissions";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { notifications } from "@mantine/notifications";
import type { ListRoutesResponse, Route } from "../types/gateon";
import { withRouteDisabled } from "../utils/routeCache";
import { FloatingAction, FormDrawer, PageHeader, useCreateFromLink } from "../components/layout";

const RouteForm = lazy(() => import("../components/RouteForm"));
const RouteList = lazy(() => import("../components/RouteList"));
const PublishAppWizard = lazy(() => import("../components/PublishApp"));

const ROUTE_LIST_FALLBACK = (
  <Card withBorder radius="lg" p={0} style={{ overflow: "hidden" }}>
    <Stack gap={0}>
      {[...Array(8)].map((_, i) => (
        <Box
          key={i}
          p="md"
          style={{
            borderBottom: i < 7 ? "1px solid var(--mantine-color-dark-4)" : "none",
          }}
        >
          <Group justify="space-between">
            <Stack gap={4} style={{ flex: 1 }}>
              <Skeleton height={22} width="35%" />
              <Skeleton height={14} width="20%" />
            </Stack>
            <Group gap="xs">
              <Skeleton height={24} width={60} radius="xl" />
              <Skeleton height={24} width={80} radius="xl" />
              <Skeleton height={28} width={28} radius="sm" />
            </Group>
          </Group>
        </Box>
      ))}
    </Stack>
  </Card>
);
const FORM_FALLBACK = (
  <Stack p="xl">
    <Skeleton height={40} mb="sm" />
    <Skeleton height={40} mb="sm" />
    <Skeleton height={150} mb="sm" />
    <Skeleton height={40} />
  </Stack>
);

export default function RoutesPage() {
  const { canWrite } = usePermissions();
  const [opened, { open, close }] = useDisclosure(false);
  const [editingRoute, setEditingRoute] = useState<Route | null>(null);
  const [publishing, { open: openPublish, close: closePublish }] = useDisclosure(false);
  const queryClient = useQueryClient();

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await apiFetch(`/v1/routes/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      if (!res.ok) throw new Error(await res.text());
      return true;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["routes"] });
      notifications.show({
        title: "Route Deleted",
        message: "The route has been successfully removed.",
        color: "green",
      });
    },
    onError: (err: unknown) => {
      notifications.show({
        title: "Error",
        message: getApiErrorMessage(err),
        color: "red",
      });
    },
  });

  const handleEdit = (route: Route) => {
    setEditingRoute(route);
    open();
  };

  const handleCreate = useCallback(() => {
    setEditingRoute(null);
    open();
  }, [open]);
  useCreateFromLink(canWrite, handleCreate);

  const pauseMutation = useMutation({
    mutationFn: async (route: Route) => {
      const res = await apiFetch("/v1/routes", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...route, disabled: !route.disabled }),
      });
      if (!res.ok) throw new Error(await res.text());
      return res.json();
    },
    // Optimistically flip `disabled` across every cached routes query so the
    // pause/resume toggle feels instant, snapshotting the prior state so we can
    // roll back if the server rejects the change.
    onMutate: async (route: Route) => {
      await queryClient.cancelQueries({ queryKey: ["routes"] });
      const snapshots = queryClient.getQueriesData<ListRoutesResponse | Route[]>({
        queryKey: ["routes"],
      });
      // Every routes query: pages of the list here, and the topology view's
      // array of all routes, which this used to throw on.
      queryClient.setQueriesData<ListRoutesResponse | Route[]>(
        { queryKey: ["routes"] },
        (current) => withRouteDisabled(current, route.id, !route.disabled),
      );
      return { snapshots };
    },
    onSuccess: (_data, route) => {
      notifications.show({
        title: route.disabled ? "Route Resumed" : "Route Paused",
        message: `"${route.name || route.id}" is now ${route.disabled ? "active" : "paused"}.`,
        color: "blue",
      });
    },
    onError: (err: unknown, _route, context) => {
      // Restore the pre-mutation cache for every affected query.
      context?.snapshots.forEach(([key, data]) => {
        queryClient.setQueryData(key, data);
      });
      notifications.show({
        title: "Error",
        message: getApiErrorMessage(err),
        color: "red",
      });
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ["routes"] });
    },
  });

  const handleClone = (route: Route) => {
    setEditingRoute({
      ...route,
      id: "",
      name: `${route.name || route.id} (copy)`,
    });
    open();
  };

  return (
    <Stack gap="lg">
      <PageHeader
        title="Routes"
        description="Which requests go where, and through which policies."
        actions={
          canWrite && (
            <Group gap="sm">
              <Button variant="default" leftSection={<IconPlus size={18} />} onClick={handleCreate}>
                New route
              </Button>
              <Button leftSection={<IconWorldUpload size={18} />} onClick={openPublish}>
                Publish an app
              </Button>
            </Group>
          )
        }
      />

      <Suspense fallback={ROUTE_LIST_FALLBACK}>
        <RouteList
          onEdit={handleEdit}
          onClone={handleClone}
          onPause={(route) => pauseMutation.mutate(route)}
          onDelete={(id) => deleteMutation.mutate(id)}
          readOnly={!canWrite}
        />
      </Suspense>

      {canWrite && <FloatingAction label="New route" onClick={handleCreate} />}

      <FormDrawer
        opened={opened}
        onClose={close}
        title={editingRoute?.id ? "Edit Route" : editingRoute ? "Clone Route" : "Create New Route"}
        width="full"
      >
        <Suspense fallback={FORM_FALLBACK}>
          <RouteForm onSuccess={close} initialData={editingRoute} />
        </Suspense>
      </FormDrawer>
      <FormDrawer opened={publishing} onClose={closePublish} title="Publish an app" width="wide">
        <Suspense fallback={FORM_FALLBACK}>
          {publishing && <PublishAppWizard onClose={closePublish} />}
        </Suspense>
      </FormDrawer>
    </Stack>
  );
}
