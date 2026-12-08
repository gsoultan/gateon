// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import React, { useState } from 'react';
import {
  Table,
  Group,
  Text,
  Badge,
  ActionIcon,
  Button,
  Modal,
  TextInput,
  Textarea,
  Switch,
  NumberInput,
  Select,
  Stack,
  Card,
  Code,
  Tooltip,
  Title,
  Pagination,
  SegmentedControl,
} from '@mantine/core';
import { IconEdit, IconTrash, IconPlus, IconShieldCheck, IconInfoCircle, IconSearch } from '@tabler/icons-react';
import { useWafRules } from '../../hooks/useWafRules';
import type {WafRule} from '../../types/gateon';
import { notifications } from '@mantine/notifications';
import { usePermissions } from '../../hooks/usePermissions';
import { RuleDefinitionEditor } from './RuleDefinitionEditor';
import { BuiltinWAFRules } from './BuiltinWAFRules';
import { useEffectiveWaf } from '../../hooks/useEffectiveWaf';
import { wafsRunningRule } from '../../utils/wafEffective';

/**
 * A rule's status as enforced: switched off, switched on and running in some
 * WAF, or switched on and above every WAF's paranoia level, which runs nowhere.
 * runsIn is null until the WAFs are known, and the switch is all there is.
 */
export function RuleStatus({ enabled, runsIn, paranoia }: { enabled: boolean; runsIn: string[] | null; paranoia: number }) {
  if (!enabled) return <Badge color="gray">Disabled</Badge>;
  if (runsIn === null) return <Badge color="green">Enabled</Badge>;
  if (runsIn.length === 0) {
    return (
      <Tooltip
        multiline
        w={300}
        label={`Paranoia level ${paranoia} is above every WAF on this gateway, so no request is checked against this rule. Lower the rule's level or raise a WAF's.`}
      >
        <Badge color="orange">Enabled · runs nowhere</Badge>
      </Tooltip>
    );
  }
  return (
    <Tooltip multiline w={300} label={`Runs in ${runsIn.join(', ')}.`}>
      <Badge color="green">Enabled</Badge>
    </Tooltip>
  );
}

export function WAFRulesTab() {
  const { canWrite } = usePermissions();
  const pageSize = 10;
  const [localSearch, setLocalSearch] = useState('');
  const [view, setView] = useState<'custom' | 'builtin'>('custom');

  const { rules, total, params, setParams, isLoading, createRule, updateRule, deleteRule } = useWafRules({
    pageSize: pageSize,
    page: 0,
    search: ''
  });
  
  // Which WAFs a rule runs in depends on their paranoia levels, so the status
  // column reads them rather than the switch alone.
  const { data: effectiveWaf } = useEffectiveWaf();
  const [opened, setOpened] = useState(false);
  const [editingRule, setEditingRule] = useState<Partial<WafRule> | null>(null);

  const activePage = (params.page || 0) + 1;
  const totalPages = Math.ceil(total / pageSize);

  const handlePageChange = (page: number) => {
    setParams(prev => ({ ...prev, page: page - 1 }));
  };

  const handleSearch = (value: string) => {
    setLocalSearch(value);
    setParams(prev => ({ ...prev, search: value, page: 0 }));
  };

  const handleCategoryFilter = (value: string | null) => {
    setParams(prev => ({ ...prev, category: value || 'all', page: 0 }));
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingRule) return;

    try {
      if (editingRule.id) {
        await updateRule({ rule: editingRule as WafRule });
        notifications.show({ title: 'Success', message: 'WAF Rule updated successfully', color: 'green' });
      } else {
        await createRule({ rule: editingRule });
        notifications.show({ title: 'Success', message: 'WAF Rule created successfully', color: 'green' });
      }
      setOpened(false);
      setEditingRule(null);
    } catch (err: any) {
      notifications.show({ title: 'Error', message: err.message || 'Failed to save rule', color: 'red' });
    }
  };

  // The confirmation names the rule. "Are you sure you want to delete this
  // rule?" was the same question for every trash icon in the table, so a
  // misclick on the wrong row read exactly like the right one.
  const handleDelete = async (rule: WafRule) => {
    const target = rule.name ? `"${rule.name}" (${rule.id})` : rule.id;
    if (window.confirm(`Delete WAF rule ${target}? Requests it matches will no longer be blocked by it.`)) {
      try {
        await deleteRule(rule.id);
        notifications.show({ title: 'Success', message: 'WAF Rule deleted successfully', color: 'green' });
      } catch (err: any) {
        notifications.show({ title: 'Error', message: err.message || 'Failed to delete rule', color: 'red' });
      }
    }
  };

  const rows = rules.map((rule) => (
    <Table.Tr key={rule.id}>
      <Table.Td>
        <Stack gap={0}>
          <Text size="sm" fw={500}>
            {rule.name}
          </Text>
          <Text size="xs" c="dimmed">
            ID: {rule.id}
          </Text>
        </Stack>
      </Table.Td>
      <Table.Td>
        <Badge variant="light">{rule.category}</Badge>
      </Table.Td>
      <Table.Td>
        <Tooltip label={rule.directive} multiline w={400}>
          <Code block style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: '300px' }}>
            {rule.directive}
          </Code>
        </Tooltip>
      </Table.Td>
      <Table.Td>
        <Badge color={rule.paranoiaLevel > 2 ? 'red' : rule.paranoiaLevel > 1 ? 'orange' : 'blue'}>
          PL {rule.paranoiaLevel}
        </Badge>
      </Table.Td>
      <Table.Td>
        <RuleStatus enabled={rule.enabled} runsIn={effectiveWaf ? wafsRunningRule(effectiveWaf, rule.paranoiaLevel) : null} paranoia={rule.paranoiaLevel} />
      </Table.Td>
      <Table.Td>
        <Group gap={4} justify="right">
          <ActionIcon
            variant="subtle"
            color="brand"
            onClick={() => {
              setEditingRule(rule);
              setOpened(true);
            }}
            disabled={!canWrite}
            aria-label={`Edit WAF rule ${rule.name || rule.id}`}
          >
            <IconEdit size={16} />
          </ActionIcon>
          <ActionIcon variant="subtle" color="red" onClick={() => handleDelete(rule)} disabled={!canWrite} aria-label={`Delete WAF rule ${rule.name || rule.id}`}>
            <IconTrash size={16} />
          </ActionIcon>
        </Group>
      </Table.Td>
    </Table.Tr>
  ));

  return (
    <Stack>
      <Group justify="space-between">
        <Stack gap={0}>
          <Title order={4}>WAF Security Rules</Title>
          <Text size="sm" c="dimmed">
            Rules you write run beside the rules built into the gateway.
          </Text>
        </Stack>
        <SegmentedControl
          aria-label="Which rules to show"
          value={view}
          onChange={(value) => setView(value === 'builtin' ? 'builtin' : 'custom')}
          data={[
            { value: 'custom', label: 'Your rules' },
            { value: 'builtin', label: 'Built-in' },
          ]}
        />
      </Group>

      {view === 'builtin' ? <BuiltinWAFRules /> : (
      <>
      <Group justify="space-between">
        <Text size="sm" c="dimmed">Stored in the database. A rule runs in every WAF whose paranoia level is at least its own.</Text>
        <Group>
          <TextInput
            placeholder="Search rules..."
            leftSection={<IconSearch size={16} />}
            value={localSearch}
            onChange={(e) => handleSearch(e.currentTarget.value)}
            w={250}
          />
          <Select
            placeholder="Category"
            data={[
              { value: 'all', label: 'All Categories' },
              { value: 'Compliance', label: 'COMPLIANCE' },
              { value: 'Initialization', label: 'INITIALIZATION' },
              { value: 'Adaptive', label: 'ADAPTIVE' },
              { value: 'Reputation', label: 'REPUTATION' },
              { value: 'DoS', label: 'DOS' },
              { value: 'Injection', label: 'INJECTION' },
              { value: 'WordPress', label: 'WORDPRESS' },
              { value: 'Malware', label: 'MALWARE' },
              { value: 'Scanner', label: 'SCANNER' },
              { value: 'Protocol', label: 'PROTOCOL' },
              { value: 'Ransomware', label: 'RANSOMWARE' },
              { value: 'RCE', label: 'RCE' },
              { value: 'gRPC', label: 'GRPC' },
              { value: 'custom', label: 'CUSTOM' },
            ]}
            value={params.category || 'all'}
            onChange={handleCategoryFilter}
            w={150}
          />
          <Button
            leftSection={<IconPlus size={16} />}
            onClick={() => {
              setEditingRule({
                name: '',
                directive: '',
                enabled: true,
                paranoiaLevel: 1,
                category: 'custom',
              });
              setOpened(true);
            }}
            disabled={!canWrite}
          >
            Add Rule
          </Button>
        </Group>
      </Group>

      <Card withBorder padding="0">
        <Table verticalSpacing="sm">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Name</Table.Th>
              <Table.Th>Category</Table.Th>
              <Table.Th>Definition</Table.Th>
              <Table.Th>Paranoia</Table.Th>
              <Table.Th>Status</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {isLoading ? (
              <Table.Tr>
                <Table.Td colSpan={6}>
                  <Text ta="center" py="xl">Loading rules...</Text>
                </Table.Td>
              </Table.Tr>
            ) : rows.length > 0 ? (
              rows
            ) : (
              <Table.Tr>
                <Table.Td colSpan={6}>
                  <Stack align="center" py="xl" gap="xs">
                    <IconShieldCheck size={48} color="var(--mantine-color-dimmed)" stroke={1} />
                    <Text c="dimmed">{localSearch ? `No rules matching "${localSearch}"` : "You have not written any rules. The built-in rules are running."}</Text>
                  </Stack>
                </Table.Td>
              </Table.Tr>
            )}
          </Table.Tbody>
        </Table>
      </Card>

      {totalPages > 1 && (
        <Group justify="center">
          <Pagination total={totalPages} value={activePage} onChange={handlePageChange} />
        </Group>
      )}
      </>
      )}

      <Modal
        opened={opened}
        onClose={() => setOpened(false)}
        title={editingRule?.id ? 'Edit WAF Rule' : 'Add New WAF Rule'}
        size="lg"
      >
        <form onSubmit={handleSave}>
          <Stack>
            <TextInput
              label="Rule Name"
              placeholder="e.g. Block Suspicious Path"
              required
              value={editingRule?.name || ''}
              onChange={(e) => setEditingRule({ ...editingRule!, name: e.target.value })}
            />
            <Group grow>
              <Select
                label="Category"
                data={['Compliance', 'Initialization', 'Adaptive', 'Reputation', 'DoS', 'Injection', 'custom']}
                value={editingRule?.category || 'custom'}
                onChange={(val) => setEditingRule({ ...editingRule!, category: val || 'custom' })}
              />
              <NumberInput
                label="Paranoia Level"
                min={1}
                max={4}
                value={editingRule?.paranoiaLevel || 1}
                onChange={(val) => setEditingRule({ ...editingRule!, paranoiaLevel: Number(val) })}
              />
            </Group>
            <RuleDefinitionEditor
              value={editingRule?.directive || ''}
              onChange={(next) => setEditingRule({ ...editingRule!, directive: next })}
            />
            <Switch
              label="Rule Enabled"
              checked={editingRule?.enabled ?? true}
              onChange={(e) => setEditingRule({ ...editingRule!, enabled: e.currentTarget.checked })}
            />
            <Group justify="right" mt="md">
              <Button variant="subtle" onClick={() => setOpened(false)}>Cancel</Button>
              <Button type="submit">Save Rule</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}

