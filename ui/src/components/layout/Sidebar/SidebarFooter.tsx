// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { ActionIcon, Avatar, Group, Menu, Stack, Text, UnstyledButton } from "@mantine/core";
import { Link } from "@tanstack/react-router";
import { IconBook2, IconDots, IconInfoCircle, IconLogout, IconRefresh, IconUser } from "@tabler/icons-react";
import { ConnectionStatus } from "../../ConnectionStatus";
import { AttentionBadge } from "../../Overview/AttentionBadge";
import { SIGN_OUT_SCOPE } from "../../signOut";
import { UpdateNotice } from "../UpdateNotice";
import classes from "./sidebar.module.css";

/** Who is signed in, and what the account menu can do for them. */
export interface SidebarAccount {
  username: string | undefined;
  role: string | undefined;
  version: string | undefined;
  refreshing: boolean;
  onRefresh: () => void;
  onSignOut: () => void;
}

const ROLE_LABEL: Record<string, string> = { admin: "Administrator", operator: "Operator", viewer: "Viewer" };

function AccountMenu({ account, compact }: { account: SidebarAccount; compact: boolean }) {
  const { username, version, refreshing, onRefresh, onSignOut } = account;
  const trigger = compact ? (
    <UnstyledButton aria-label="Account menu">
      <Avatar color="brand" radius="xl" size={30}>
        {username?.charAt(0)?.toUpperCase() || <IconUser size={16} />}
      </Avatar>
    </UnstyledButton>
  ) : (
    <ActionIcon variant="subtle" color="gray" aria-label="Account menu">
      <IconDots size={17} stroke={1.6} />
    </ActionIcon>
  );
  return (
    <Menu width={240} position="top-end">
      <Menu.Target>{trigger}</Menu.Target>
      <Menu.Dropdown>
        {version && <Menu.Label>Gateon {version}</Menu.Label>}
        <Menu.Item leftSection={<IconUser size={16} stroke={1.6} />} component={Link} to="/profile">
          Profile
        </Menu.Item>
        <Menu.Item leftSection={<IconBook2 size={16} stroke={1.6} />} component={Link} to="/docs">
          Documentation
        </Menu.Item>
        <Menu.Item leftSection={<IconInfoCircle size={16} stroke={1.6} />} component={Link} to="/about">
          About Gateon
        </Menu.Item>
        <Menu.Item leftSection={<IconRefresh size={16} stroke={1.6} />} onClick={onRefresh} disabled={refreshing}>
          {refreshing ? "Refreshing…" : "Refresh status"}
        </Menu.Item>
        <Menu.Divider />
        <Menu.Item color="red" leftSection={<IconLogout size={16} stroke={1.6} />} onClick={onSignOut}>
          Sign out
          <Text size="xs" c="dimmed">
            {SIGN_OUT_SCOPE}
          </Text>
        </Menu.Item>
      </Menu.Dropdown>
    </Menu>
  );
}

/**
 * The bottom of the sidebar: a newer release if there is one, the gateway's
 * connection and what needs attention, then the account. Collapsed, it keeps
 * the bell and the avatar, which open the same places.
 */
export function SidebarFooter({ expanded, account }: { expanded: boolean; account: SidebarAccount }) {
  if (!expanded) {
    return (
      <Stack gap="xs" align="center">
        <AttentionBadge />
        <AccountMenu account={account} compact />
      </Stack>
    );
  }
  return (
    <Stack gap="sm">
      <UpdateNotice />
      <Group justify="space-between" wrap="nowrap" gap="xs">
        <ConnectionStatus />
        <AttentionBadge />
      </Group>
      <Group wrap="nowrap" gap="sm" className={classes.account}>
        <Avatar color="brand" radius="xl" size={30}>
          {account.username?.charAt(0)?.toUpperCase() || <IconUser size={16} />}
        </Avatar>
        <Link to="/profile" className={classes.accountLink} aria-label="Your profile">
          <Text size="sm" fw={500} truncate>
            {account.username || "Account"}
          </Text>
          <Text size="xs" c="dimmed" truncate>
            {ROLE_LABEL[account.role ?? ""] ?? account.role ?? ""}
          </Text>
        </Link>
        <AccountMenu account={account} compact={false} />
      </Group>
    </Stack>
  );
}
