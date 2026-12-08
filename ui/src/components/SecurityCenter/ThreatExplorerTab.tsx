// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import React, { useEffect, useMemo, useState } from "react";
import {
  Card,
  Group,
  Stack,
  Text,
  Badge,
  Table,
  TextInput,
  Select,
  ActionIcon,
  Button,
  Loader,
  Alert,
  Modal,
  Tooltip,
  Center,
  Pagination,
  ThemeIcon,
  Tabs,
  Skeleton,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import {
  IconSearch,
  IconShieldCheck,
  IconMap2,
  IconAlertTriangle,
  IconRefresh,
  IconUserCheck,
  IconBrain,
  IconRobot,
  IconUsers,
  IconBug,
  IconShieldLock,
  IconBolt,
  IconPlus,
} from "@tabler/icons-react";
import { useSecurityThreats, useRemoveMitigation, useDiagnostics } from "../../hooks/useGateon";
import { useTableDensity } from "../../hooks/useTableDensity";
import { useScopedPage } from "../../hooks/useScopedPage";
import { SecurityAnomalyModal } from "../SecurityAnomalyModal";
import { ManualMitigationModal } from "./ManualMitigationModal";
import TraceVisualizer from "../Diagnostics/TraceVisualizer";
import { QueryError } from "../QueryError";
import type { Anomaly } from "../../types/gateon";
import { formatLiftsIn, msUntilLiftsInChanges, safeFormatDate } from "../../utils/format";
import { getSeverityColor, splitScopedBlock } from "../../utils/security";
import { notifications } from "@mantine/notifications";
import { usePermissions } from "../../hooks/usePermissions";

const PAGE_SIZE = 15;

// A kernel rate limit, listed among the IP mitigations: its row's description
// is the rate, the reason and when it lapses, which is what an operator needs
// in place of a URL. See throttleAnomaly in internal/api.
const KERNEL_THROTTLE = "kernel_throttle";
const isKernelThrottle = (threat: Anomaly | null) => threat?.type === KERNEL_THROTTLE;

// LiftsIn counts down to a mitigation's expiry and stays right while the page
// is open. It keeps no interval: it sleeps until its own text would change
// (msUntilLiftsInChanges), and the timer is cleared with the row.
function LiftsIn({ expiresAt }: { expiresAt: string }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const wait = msUntilLiftsInChanges(expiresAt, now);
    if (wait === null) return;
    const timer = setTimeout(() => setNow(Date.now()), wait);
    return () => clearTimeout(timer);
  }, [expiresAt, now]);

  const text = formatLiftsIn(expiresAt, now);
  if (!text) return null;
  return (
    <Tooltip label={safeFormatDate(expiresAt, "MMM d, HH:mm:ss")}>
      <Text size="xs" c="dimmed" data-testid="lifts-in">{text}</Text>
    </Tooltip>
  );
}

export type ThreatView = "detected" | "mitigated" | "all";

/**
 * With `view`, the tab shows one list and hides its own pills: the Security
 * page's Threats tab is the detected list, its Blocks tab the mitigated one.
 */
export function ThreatExplorerTab({ view }: { view?: ThreatView } = {}) {
  const { canWrite } = usePermissions();
  const [search, setSearch] = useState("");
  const [categoryFilter, setCategoryFilter] = useState<string | null>("all");
  const [mitigatedFilter, setMitigatedFilter] = useState<string | null>(view ?? "detected");
  const [mitigationSubTab, setMitigationSubTab] = useState<string | null>("user");
  // Every filter the query reads, so any change returns to the first page.
  const [page, setPage] = useScopedPage(
    JSON.stringify([search, categoryFilter, mitigatedFilter, mitigationSubTab]),
  );

  const { data, isLoading, error, refetch } = useSecurityThreats({
    limit: PAGE_SIZE,
    offset: (page - 1) * PAGE_SIZE,
    search,
    category: categoryFilter || "all",
    status: (mitigatedFilter === "mitigated") 
      ? (mitigationSubTab === "user" ? "userMitigated" : "ipMitigated")
      : (mitigatedFilter || "all"),
  });

  const { data: diagData } = useDiagnostics();
  const totalMitigations = diagData?.totalMitigations || 0;

  const density = useTableDensity();
  const removeMitigation = useRemoveMitigation();
  const [unmitigating, setUnmitigating] = useState<string | null>(null);
  // "Allow" re-admits a source the gateway had blocked. It used to fire on the
  // click itself, with nothing between a misclick and an unblocked attacker;
  // the same action in SecurityAnomalyModal has always confirmed first.
  const [pendingAllow, setPendingAllow] = useState<Anomaly | null>(null);
  const [selectedAnomaly, setSelectedAnomaly] = useState<Anomaly | null>(null);
  const [opened, { open, close }] = useDisclosure(false);
  const [manualMitigationOpened, { open: openManualMitigation, close: closeManualMitigation }] = useDisclosure(false);
  const [traceIp, setTraceIp] = useState<string>("");
  const [traceOpened, { open: openTrace, close: closeTrace }] = useDisclosure(false);

  const threats = data?.threats || [];
  const totalCount = data?.totalCount || 0;

  const categories = useMemo(() => {
    if (!threats) return ["all"];
    const cats = new Set(threats.map((t) => t.category).filter((c): c is string => !!c));
    return ["all", ...Array.from(cats)];
  }, [threats]);

  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE));

  const getThreatIcon = (type: string, category?: string) => {
    const t = type.toLowerCase();
    const cat = (category || "").toLowerCase();
    
    if (t.includes('waf') || t.includes('sqli') || t.includes('xss') || cat === 'injection') return <IconShieldLock size={16} />;
    if (t.includes('bot') || t.includes('scanner') || cat === 'scanner') return <IconRobot size={16} />;
    if (t.includes('brute') || t.includes('impossibleTravel')) return <IconUsers size={16} />;
    if (t.includes('exploit') || t.includes('rce') || t.includes('lfi') || cat === 'malware') return <IconBug size={16} />;
    if (cat === 'dlp' || t.includes('leak')) return <IconShieldCheck size={16} />;
    if (cat === 'dos' || t.includes('ddos') || t.includes('flood')) return <IconBolt size={16} />;
    return <IconAlertTriangle size={16} />;
  };

  const handleUnmitigate = async (threat: Anomaly) => {
    const id = threat.source;
    setUnmitigating(id);
    try {
      await removeMitigation.mutateAsync({ source: threat.source, ja4plus: threat.ja4plus, ja4h: threat.ja4h });
      notifications.show({
        title: 'Mitigation Removed',
        message: `Mitigation for ${threat.source} has been removed.`,
        color: 'green',
      });
      refetch();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to remove mitigation';
      notifications.show({
        title: 'Error',
        message: message,
        color: 'red',
      });
    } finally {
      setUnmitigating(null);
    }
  };

  const handleRowClick = (anomaly: Anomaly) => {
    setSelectedAnomaly(anomaly);
    open();
  };

  const handleTraceClick = (e: React.MouseEvent, ip: string) => {
    e.stopPropagation();
    setTraceIp(ip);
    openTrace();
  };

  const renderTableContent = () => {
    if (isLoading) {
      return Array(5).fill(0).map((_, i) => (
        <Table.Tr key={i}>
          <Table.Td><Skeleton height={20} radius="sm" /></Table.Td>
          <Table.Td><Skeleton height={20} radius="sm" /></Table.Td>
          <Table.Td><Skeleton height={20} radius="sm" /></Table.Td>
          <Table.Td><Skeleton height={20} radius="sm" /></Table.Td>
          <Table.Td><Skeleton height={20} radius="sm" /></Table.Td>
          <Table.Td><Skeleton height={20} radius="sm" /></Table.Td>
          <Table.Td><Skeleton height={20} radius="sm" /></Table.Td>
        </Table.Tr>
      ));
    }

    if (threats.length === 0) {
      return (
        <Table.Tr>
          <Table.Td colSpan={7}>
            <Center py="xl">
              <Stack align="center" gap="xs">
                <IconShieldCheck size={48} color="var(--mantine-color-teal-6)" style={{ opacity: 0.5 }} />
                <Text fw={700} c="dimmed">No threats found</Text>
                <Text size="xs" c="dimmed">Everything looks quiet for this selection.</Text>
              </Stack>
            </Center>
          </Table.Td>
        </Table.Tr>
      );
    }

    return threats.map((threat, index) => (
      <Table.Tr key={index} style={{ cursor: 'pointer' }} onClick={() => handleRowClick(threat)}>
        <Table.Td>
          <Text size="xs" c="dimmed">
            {safeFormatDate(threat.timestamp, 'MMM d, HH:mm:ss')}
          </Text>
        </Table.Td>
        <Table.Td>
          <Group gap={4}>
            <Text size="sm" fw={700} ff="monospace">{threat.source}</Text>
            <Tooltip label="Trace Visualizer">
              <ActionIcon variant="subtle" size="xs" onClick={(e) => handleTraceClick(e, threat.source)}>
                <IconMap2 size={12} />
              </ActionIcon>
            </Tooltip>
          </Group>
        </Table.Td>
        <Table.Td>
          {isKernelThrottle(threat) ? (
            <Tooltip label={threat.description} multiline w={320}>
              <Text size="xs" c="dimmed" style={{ maxWidth: 240, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {threat.description}
              </Text>
            </Tooltip>
          ) : (
            <Tooltip label={threat.requestUri || '/'}>
              <Text size="xs" c="dimmed" style={{ maxWidth: 150, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {threat.requestUri || '/'}
              </Text>
            </Tooltip>
          )}
        </Table.Td>
        <Table.Td>
          <Group gap="sm" wrap="nowrap">
            <ThemeIcon 
              variant="light" 
              color={getSeverityColor(threat.severity)} 
              size="sm"
            >
              {getThreatIcon(threat.type || '', threat.category)}
            </ThemeIcon>
            <Stack gap={0}>
              <Text size="xs" fw={700} style={{ textTransform: 'uppercase' }}>
                {threat.type?.replace(/_/g, ' ')}
              </Text>
              <Text size="xs" c="dimmed">{threat.category}</Text>
              {(threat.occurrences ?? 0) > 1 && (
                <Tooltip label="The same refusal repeated, counted on this one row from its time on" multiline w={260}>
                  <Text size="xs" c="dimmed" data-testid="threat-occurrences">
                    {`× ${threat.occurrences!.toLocaleString()} requests`}
                  </Text>
                </Tooltip>
              )}
            </Stack>
          </Group>
        </Table.Td>
        <Table.Td>
          <Badge color={getSeverityColor(threat.severity)} variant="outline" size="xs">
            {threat.severity}
          </Badge>
        </Table.Td>
        <Table.Td>
          <Stack gap={2}>
            {isKernelThrottle(threat) ? (
              <Badge color="yellow" variant="light" size="xs">Throttled</Badge>
            ) : (
              <Badge color={threat.mitigated ? "teal" : "orange"} variant="light" size="xs">
                {threat.mitigated ? "Mitigated" : "Detected"}
              </Badge>
            )}
            {threat.expiresAt && <LiftsIn expiresAt={threat.expiresAt} />}
          </Stack>
        </Table.Td>
        <Table.Td>
          <Group gap={4}>
            <Button 
              size="compact-xs" 
              variant="light" 
              onClick={() => handleRowClick(threat)}
            >
              Details
            </Button>
            {threat.mitigated && canWrite && (
              <Button 
                size="compact-xs" 
                variant="subtle" 
                color="red"
                loading={unmitigating === threat.source}
                onClick={(e) => {
                  e.stopPropagation();
                  setPendingAllow(threat);
                }}
              >
                Allow
              </Button>
            )}
          </Group>
        </Table.Td>
      </Table.Tr>
    ));
  };

  if (error) {
    // Through QueryError rather than `error.message` verbatim: the message is
    // the server's error body, and a permission envelope or a stack trace is
    // not something to put in front of the operator.
    return <QueryError error={error} what="threats" onRetry={() => void refetch()} />;
  }

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="md">
        <Tabs value={mitigatedFilter} onChange={setMitigatedFilter} variant="pills" radius="md">
          {!view && (
          <Tabs.List className="scrollable-tabs-list">
            <Tabs.Tab value="detected" leftSection={<IconAlertTriangle size={16} />}>Active Threats</Tabs.Tab>
            <Tabs.Tab value="mitigated" leftSection={<IconShieldCheck size={16} />}>Mitigated ({totalMitigations})</Tabs.Tab>
            <Tabs.Tab value="all">Historical Logs</Tabs.Tab>
          </Tabs.List>
          )}
        </Tabs>

        {mitigatedFilter === "mitigated" && (
          <Tabs value={mitigationSubTab} onChange={setMitigationSubTab} variant="outline" radius="md">
            <Tabs.List className="scrollable-tabs-list">
              <Tabs.Tab value="user" leftSection={<IconUserCheck size={16} />}>User Mitigations</Tabs.Tab>
              <Tabs.Tab value="ip" leftSection={<IconShieldLock size={16} />}>IP Mitigations</Tabs.Tab>
            </Tabs.List>
          </Tabs>
        )}
      </Group>

      <Card withBorder radius="md" p="md">
        <Group justify="space-between" mb="md">
          <Group gap="sm" grow style={{ flex: 1 }}>
            <TextInput
              placeholder="Search by IP, type or description..."
              leftSection={<IconSearch size={16} />}
              value={search}
              onChange={(e) => setSearch(e.currentTarget.value)}
            />
            <Select
              placeholder="Category"
              data={categories.map(c => ({ value: c, label: c === 'all' ? 'All Categories' : c.toUpperCase() }))}
              value={categoryFilter}
              onChange={setCategoryFilter}
            />
          </Group>
          <Button variant="light" leftSection={<IconRefresh size={16} />} onClick={() => refetch()}>
            Refresh
          </Button>
          {canWrite && (
            <Button color="red" leftSection={<IconPlus size={16} />} onClick={openManualMitigation}>
              Add Mitigation
            </Button>
          )}
        </Group>

        <Table.ScrollContainer minWidth={800}>
          <Table {...density} highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Timestamp</Table.Th>
                <Table.Th>Source</Table.Th>
                <Table.Th>URL</Table.Th>
                <Table.Th>Type / Category</Table.Th>
                <Table.Th>Severity</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {renderTableContent()}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>

        {totalCount > PAGE_SIZE && (
          <Group justify="space-between" align="center" mt="md">
            <Text size="xs" c="dimmed">
              Showing {(page - 1) * PAGE_SIZE + 1}–
              {Math.min(page * PAGE_SIZE, totalCount)} of{" "}
              {totalCount}
            </Text>
            <Pagination
              total={totalPages}
              value={page}
              onChange={setPage}
              size="sm"
              radius="md"
            />
          </Group>
        )}
      </Card>

      <ManualMitigationModal 
        opened={manualMitigationOpened} 
        onClose={closeManualMitigation} 
      />

      <Modal
        opened={pendingAllow !== null}
        onClose={() => setPendingAllow(null)}
        title={<Text fw={700}>Allow this source again?</Text>}
        centered
        size="sm"
      >
        <Stack gap="md">
          {isKernelThrottle(pendingAllow) ? (
            <Alert color="red" icon={<IconAlertTriangle size={16} />}>
              This lifts the kernel rate limit on <b>{pendingAllow?.source}</b> and resets the automatic
              history that set it. It will be able to send at full rate again.
            </Alert>
          ) : splitScopedBlock(pendingAllow?.source) ? (
            <Alert color="red" icon={<IconAlertTriangle size={16} />}>
              This lifts the block on the client build <b>{splitScopedBlock(pendingAllow?.source)?.build}</b> for
              clients on <b>{splitScopedBlock(pendingAllow?.source)?.network}</b>. They will be able to reach your
              services again.
            </Alert>
          ) : (
            <Alert color="red" icon={<IconAlertTriangle size={16} />}>
              This removes the mitigation for <b>{pendingAllow?.source}</b>
              {pendingAllow?.ja4plus && pendingAllow.ja4plus !== pendingAllow.source
                ? ` (fingerprint ${pendingAllow.ja4plus})`
                : ""}
              . It will be able to reach your services again.
            </Alert>
          )}
          <Group justify="flex-end" gap="sm">
            <Button variant="default" onClick={() => setPendingAllow(null)}>
              Cancel
            </Button>
            <Button
              color="red"
              data-testid="confirm-allow"
              onClick={() => {
                const threat = pendingAllow;
                setPendingAllow(null);
                if (threat) void handleUnmitigate(threat);
              }}
            >
              Allow {pendingAllow?.source}
            </Button>
          </Group>
        </Stack>
      </Modal>

      <SecurityAnomalyModal
        anomaly={selectedAnomaly}
        opened={opened}
        onClose={close}
      />

      <TraceVisualizer
        opened={traceOpened}
        onClose={closeTrace}
        targetIp={traceIp}
      />
    </Stack>
  );
}
