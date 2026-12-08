// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Fragment } from "react";
import { ActionIcon, AppShell, Divider, Group, NavLink, ScrollArea, Stack, Tooltip } from "@mantine/core";
import { Link, useLocation } from "@tanstack/react-router";
import { IconLayoutSidebarLeftCollapse, IconLayoutSidebarLeftExpand } from "@tabler/icons-react";
import { CommandSearchButton } from "../../CommandPalette/CommandSearchButton";
import { isActivePath, type NavSection } from "../navigation";
import { SidebarFooter, type SidebarAccount } from "./SidebarFooter";
import classes from "./sidebar.module.css";

interface SidebarProps {
  sections: NavSection[];
  /** False when the desktop sidebar is collapsed to icons. */
  expanded: boolean;
  isMobile: boolean;
  onToggleSidebar: () => void;
  account: SidebarAccount;
}

/**
 * The whole frame of the dashboard on a computer: the name, search, every
 * page, and at the bottom the gateway's health and the account. There is no
 * top bar; everything it held lives here, so a page starts at its title.
 */
export function Sidebar({ sections, expanded, isMobile, onToggleSidebar, account }: SidebarProps) {
  const { pathname } = useLocation();
  const toggleLabel = expanded ? "Collapse sidebar" : "Expand sidebar";
  return (
    <>
      <AppShell.Section className={classes.top}>
        <Group justify={expanded ? "space-between" : "center"} wrap="nowrap" gap="xs">
          {expanded && (
            <Link to="/" className={classes.brand} aria-label="Gateon overview">
              <img src="/gateon-logo.svg" alt="" width={24} height={24} />
              <span>Gateon</span>
            </Link>
          )}
          {!isMobile && (
            <Tooltip label={toggleLabel} position="right">
              <ActionIcon variant="subtle" color="gray" onClick={onToggleSidebar} aria-label={toggleLabel}>
                {expanded ? <IconLayoutSidebarLeftCollapse size={17} stroke={1.6} /> : <IconLayoutSidebarLeftExpand size={17} stroke={1.6} />}
              </ActionIcon>
            </Tooltip>
          )}
        </Group>
        <CommandSearchButton compact={!expanded} />
      </AppShell.Section>

      <AppShell.Section grow component={ScrollArea} scrollbarSize={6} className={classes.navArea}>
        <nav aria-label="Main navigation">
          {sections.map((section, index) => (
            <Fragment key={section.title || "home"}>
              {expanded
                ? section.title && <div className={classes.sectionTitle}>{section.title}</div>
                : index > 0 && <Divider my={8} mx={10} />}
              <Stack gap={1}>
                {section.items.map((item) => (
                  <Tooltip key={item.to} label={item.label} position="right" disabled={expanded} offset={12}>
                    <NavLink
                      component={Link}
                      to={item.to}
                      label={expanded ? item.label : undefined}
                      aria-label={expanded ? undefined : item.label}
                      leftSection={<item.icon size={17} stroke={1.6} />}
                      active={isActivePath(pathname, item.to)}
                      classNames={{ root: expanded ? classes.link : `${classes.link} ${classes.linkCollapsed}`, section: classes.linkIcon }}
                    />
                  </Tooltip>
                ))}
              </Stack>
            </Fragment>
          ))}
        </nav>
      </AppShell.Section>

      <AppShell.Section className={classes.footer}>
        <SidebarFooter expanded={expanded} account={account} />
      </AppShell.Section>
    </>
  );
}
