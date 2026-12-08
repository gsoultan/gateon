// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { UnstyledButton, Group, Text, Kbd, Tooltip, ActionIcon } from "@mantine/core";
import { useOs } from "@mantine/hooks";
import { IconSearch } from "@tabler/icons-react";
import { useCommandPalette } from "./CommandPalette";

interface CommandSearchButtonProps {
  /** Icon only: the collapsed sidebar and the phone's top bar. */
  compact?: boolean;
}

/**
 * Opens the ⌘K palette. In the sidebar it is a full-width search field with
 * the platform's shortcut; collapsed, or on a phone, it is an icon.
 */
export function CommandSearchButton({ compact = false }: CommandSearchButtonProps) {
  const { open } = useCommandPalette();
  const os = useOs();
  const modKey = os === "macos" ? "⌘" : "Ctrl";

  if (compact) {
    return (
      <Tooltip label={`Search (${modKey} K)`} position="right">
        <ActionIcon onClick={open} variant="default" size="lg" radius="md" aria-label="Open command palette" style={{ alignSelf: "center" }}>
          <IconSearch size={16} />
        </ActionIcon>
      </Tooltip>
    );
  }
  return (
    <UnstyledButton
      onClick={open}
      aria-label="Open command palette"
      px={10}
      h={34}
      w="100%"
      style={{
        borderRadius: "var(--mantine-radius-md)",
        border: "1px solid var(--mantine-color-default-border)",
        backgroundColor: "var(--mantine-color-body)",
      }}
    >
      <Group justify="space-between" wrap="nowrap" gap="sm">
        <Group gap={8} wrap="nowrap">
          <IconSearch size={15} color="var(--mantine-color-dimmed)" />
          <Text size="sm" c="dimmed">
            Search or jump to
          </Text>
        </Group>
        <Kbd size="xs">{modKey} K</Kbd>
      </Group>
    </UnstyledButton>
  );
}
