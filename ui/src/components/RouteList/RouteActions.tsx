// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { ActionIcon, Menu } from "@mantine/core";
import { IconCopy, IconDots, IconEdit, IconPlayerPause, IconPlayerPlay, IconTrash } from "@tabler/icons-react";
import type { Route } from "../../types/gateon";

export interface RouteHandlers {
  onEdit?: (route: Route) => void;
  onClone?: (route: Route) => void;
  onPause?: (route: Route) => void;
  onDelete: (route: Route) => void;
}

/** The per-route menu. Delete only asks for confirmation; it never deletes here. */
export function RouteActions({ route, handlers }: { route: Route; handlers: RouteHandlers }) {
  const name = route.name || route.id;
  return (
    <Menu position="bottom-end" width={180}>
      <Menu.Target>
        <ActionIcon
          variant="subtle"
          color="gray"
          aria-label={`Manage route ${name}`}
          onClick={(e) => e.stopPropagation()}
        >
          <IconDots size={16} />
        </ActionIcon>
      </Menu.Target>
      <Menu.Dropdown onClick={(e) => e.stopPropagation()}>
        <Menu.Item leftSection={<IconEdit size={15} />} onClick={() => handlers.onEdit?.(route)}>
          Edit
        </Menu.Item>
        <Menu.Item leftSection={<IconCopy size={15} />} onClick={() => handlers.onClone?.(route)}>
          Duplicate
        </Menu.Item>
        <Menu.Item
          leftSection={route.disabled ? <IconPlayerPlay size={15} /> : <IconPlayerPause size={15} />}
          onClick={() => handlers.onPause?.(route)}
        >
          {route.disabled ? "Resume" : "Pause"}
        </Menu.Item>
        <Menu.Divider />
        <Menu.Item color="red" leftSection={<IconTrash size={15} />} onClick={() => handlers.onDelete(route)}>
          Delete…
        </Menu.Item>
      </Menu.Dropdown>
    </Menu>
  );
}
