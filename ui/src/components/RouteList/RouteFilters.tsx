// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { CloseButton, Group, Loader, Select, TextInput } from "@mantine/core";
import { IconSearch } from "@tabler/icons-react";

export type RouteStatusFilter = "all" | "active" | "paused";

export interface RouteFilterValues {
  search: string;
  host: string;
  path: string;
  type: string;
  status: RouteStatusFilter;
}

interface RouteFiltersProps {
  values: RouteFilterValues;
  searching: boolean;
  onChange: (next: Partial<RouteFilterValues>) => void;
}

const TYPE_OPTIONS = [
  { value: "all", label: "All types" },
  { value: "http", label: "HTTP" },
  { value: "grpc", label: "gRPC" },
  { value: "graphql", label: "GraphQL" },
];

const STATUS_OPTIONS = [
  { value: "all", label: "Any status" },
  { value: "active", label: "Active" },
  { value: "paused", label: "Paused" },
];

function clear(label: string, value: string, onClear: () => void) {
  return value ? <CloseButton size="sm" aria-label={`Clear ${label}`} onClick={onClear} /> : null;
}

/** Search plus the filters the gateway applies server-side. */
export function RouteFilters({ values, searching, onChange }: RouteFiltersProps) {
  return (
    <Group gap="xs" wrap="wrap">
      <TextInput
        aria-label="Search routes"
        placeholder="Search by name, ID, rule or service"
        leftSection={searching ? <Loader size={14} /> : <IconSearch size={16} />}
        rightSection={clear("search", values.search, () => onChange({ search: "" }))}
        value={values.search}
        onChange={(e) => onChange({ search: e.currentTarget.value })}
        style={{ flex: "1 1 260px" }}
      />
      <TextInput
        aria-label="Filter by host"
        placeholder="Host"
        rightSection={clear("host filter", values.host, () => onChange({ host: "" }))}
        value={values.host}
        onChange={(e) => onChange({ host: e.currentTarget.value })}
        w={170}
      />
      <TextInput
        aria-label="Filter by path"
        placeholder="Path prefix"
        rightSection={clear("path filter", values.path, () => onChange({ path: "" }))}
        value={values.path}
        onChange={(e) => onChange({ path: e.currentTarget.value })}
        w={140}
      />
      <Select
        aria-label="Filter by type"
        w={130}
        value={values.type}
        allowDeselect={false}
        onChange={(v) => onChange({ type: v ?? "all" })}
        data={TYPE_OPTIONS}
      />
      <Select
        aria-label="Filter by status"
        w={130}
        value={values.status}
        allowDeselect={false}
        onChange={(v) => onChange({ status: (v as RouteStatusFilter | null) ?? "all" })}
        data={STATUS_OPTIONS}
      />
    </Group>
  );
}
