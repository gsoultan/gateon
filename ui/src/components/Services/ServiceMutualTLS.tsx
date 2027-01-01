// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Alert, Badge, Button, Group, Modal, Pagination, Skeleton, Stack, Switch, Table, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { IconAlertTriangle, IconDownload, IconShieldLock } from "@tabler/icons-react";
import type { Service } from "../../types/gateon";
import type { IssueServiceInstanceCertificateResponse } from "../../services/gen/gateon/v1/service_pb";
import {
  CERTIFICATES_PAGE_SIZE,
  useIssueInstanceCertificate,
  useRevokeInstanceCertificate,
  useServiceCertificates,
  useSetServiceMutualTLS,
} from "../../hooks/useServiceMTLS";
import { getApiErrorMessage } from "../../hooks/apiError";
import { QueryError } from "../QueryError";
import { IssuedCertificate } from "./IssuedCertificate";
import { CERT_WARN_DAYS } from "../Overview/attention";
import { expiryOf, expiryText, instanceRows, saveText, shortFingerprint, type InstanceRow } from "./serviceMtls";

// The alert names a few instances; the table below shows each one.
const NAMED_IN_ALERT = 3;
const namesOf = (hosts: string[]) =>
  hosts.length <= NAMED_IN_ALERT ? hosts.join(", ") : `${hosts.slice(0, NAMED_IN_ALERT).join(", ")} and ${hosts.length - NAMED_IN_ALERT} more`;

const EXPIRY_COLOR = { ok: "dimmed", soon: "orange.6", expired: "red" } as const;

const failed = (title: string) => (err: unknown) =>
  notifications.show({ title, message: getApiErrorMessage(err), color: "red" });

/** Mutual TLS between the gateway and one service's instances (ADR 0115, phase 2). */
export function ServiceMutualTLS({ service, canWrite }: { service: Service; canWrite: boolean }) {
  const [page, setPage] = useState(1);
  const { data, isLoading, isError, error, refetch } = useServiceCertificates(service.id, page - 1);
  const setMTLS = useSetServiceMutualTLS(service.id);
  const issue = useIssueInstanceCertificate(service.id);
  const revoke = useRevokeInstanceCertificate(service.id);
  const [confirmOn, setConfirmOn] = useState(false);
  const [pendingRevoke, setPendingRevoke] = useState<InstanceRow | null>(null);
  const [issued, setIssued] = useState<{ response: IssueServiceInstanceCertificateResponse; port: string } | null>(null);

  if (isLoading) return <Skeleton height={160} radius="md" />;
  if (isError) return <QueryError error={error} what="this service's certificates" onRetry={refetch} />;

  const on = data?.mutualTls ?? false;
  const rows = instanceRows((service.weightedTargets || []).map((t) => t.url), data?.certificates ?? []);
  const total = data?.totalCount ?? 0;
  const now = Date.now();
  const expiries = new Map(rows.map((r) => [r.host, r.current ? expiryOf(r.current.notAfter, now, CERT_WARN_DAYS) : null]));
  const dueSoon = rows.filter((r) => expiries.get(r.host)?.state === "soon" || expiries.get(r.host)?.state === "expired");

  const toggle = (enabled: boolean) =>
    setMTLS.mutate(enabled, {
      onSuccess: () => {
        setConfirmOn(false);
        notifications.show({ title: enabled ? "Mutual TLS on" : "Mutual TLS off", message: service.name, color: "green" });
      },
      onError: failed("Mutual TLS was not changed"),
    });
  const issueFor = (row: InstanceRow) =>
    issue.mutate(row.host, { onSuccess: (response) => setIssued({ response, port: row.port }), onError: failed("No certificate was issued") });

  return (
    <Stack gap="lg">
      <Switch
        label="Mutual TLS"
        description="Gateon proves itself to each instance with its own certificate, and accepts an instance only with the certificate issued to it here."
        checked={on}
        disabled={!canWrite || setMTLS.isPending}
        onChange={(e) => (e.currentTarget.checked ? setConfirmOn(true) : toggle(false))}
      />
      {data?.caCertificatePem && (
        <Group>
          <Button size="xs" variant="light" leftSection={<IconDownload size={14} />} onClick={() => saveText("gateon-ca.crt", data.caCertificatePem)}>
            gateon-ca.crt
          </Button>
          <Text size="xs" c="dimmed">
            Every instance installs this to check that the caller is Gateon.
          </Text>
        </Group>
      )}

      <Stack gap="xs">
        <Text fw={600}>Instances</Text>
        {dueSoon.length > 0 && (
          <Alert color="orange" variant="light" icon={<IconAlertTriangle size={16} />} title="Certificates to replace">
            <Text size="sm">
              {namesOf(dueSoon.map((r) => r.host))}: the certificate expires within {CERT_WARN_DAYS} days, or has expired.
              Nothing renews these. Issue a new certificate, install it on the instance, then revoke the old one.
            </Text>
          </Alert>
        )}
        {rows.length === 0 ? (
          <Text size="sm" c="dimmed">
            This service has no instances with an address yet. Add them in Edit.
          </Text>
        ) : (
          <Table verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Instance</Table.Th>
                <Table.Th>Certificate</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((row) => (
                <Table.Tr key={row.host}>
                  <Table.Td>
                    <Text size="sm" ff="monospace">{row.host}</Text>
                  </Table.Td>
                  <Table.Td>
                    {row.current ? (
                      <Stack gap={0}>
                        <Text size="xs" ff="monospace">{shortFingerprint(row.current.fingerprint)}</Text>
                        <Text size="xs" c={EXPIRY_COLOR[expiries.get(row.host)?.state ?? "ok"]}>
                          {expiryText(row.current.notAfter, expiries.get(row.host) ?? null)}
                        </Text>
                      </Stack>
                    ) : (
                      <Badge color="gray" variant="light">None</Badge>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Group gap="xs" justify="flex-end" wrap="nowrap">
                      <Button size="compact-xs" variant="light" disabled={!canWrite} loading={issue.isPending && issue.variables === row.host} onClick={() => issueFor(row)}>
                        {row.current ? "New certificate" : "Issue certificate"}
                      </Button>
                      {row.current && (
                        <Button size="compact-xs" variant="subtle" color="red" disabled={!canWrite} onClick={() => setPendingRevoke(row)}>
                          Revoke
                        </Button>
                      )}
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
        {total > CERTIFICATES_PAGE_SIZE && (
          <Group justify="space-between">
            <Text size="xs" c="dimmed">{total} certificates issued, revoked ones included.</Text>
            <Pagination size="sm" total={Math.ceil(total / CERTIFICATES_PAGE_SIZE)} value={page} onChange={setPage} />
          </Group>
        )}
      </Stack>

      <Modal opened={confirmOn} onClose={() => setConfirmOn(false)} title={`Turn on mutual TLS for "${service.name}"`} centered radius="md">
        <Stack gap="md">
          <Alert color="yellow" icon={<IconShieldLock size={16} />}>
            <Text size="sm">
              Gateon will connect to its {rows.length} instance(s) over TLS and reach each only once it serves the certificate issued to it here.
              Issue and install the certificates next; until then the instances are unreachable.
            </Text>
          </Alert>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setConfirmOn(false)}>Cancel</Button>
            <Button loading={setMTLS.isPending} onClick={() => toggle(true)}>Turn on</Button>
          </Group>
        </Stack>
      </Modal>
      <Modal opened={pendingRevoke !== null} onClose={() => setPendingRevoke(null)} title="Revoke certificate" centered radius="md">
        {pendingRevoke?.current && (
          <Stack gap="md">
            <Text size="sm">
              Revoke the certificate of {pendingRevoke.host} (serial {pendingRevoke.current.serial})? Gateon refuses the
              instance within a minute, until it serves a new certificate.
            </Text>
            <Group justify="flex-end">
              <Button variant="default" onClick={() => setPendingRevoke(null)}>Cancel</Button>
              <Button
                color="red"
                loading={revoke.isPending}
                onClick={() =>
                  pendingRevoke.current &&
                  revoke.mutate(pendingRevoke.current.serial, {
                    onSuccess: () => setPendingRevoke(null),
                    onError: failed("The certificate was not revoked"),
                  })
                }
              >
                Revoke certificate of {pendingRevoke.host}
              </Button>
            </Group>
          </Stack>
        )}
      </Modal>
      <IssuedCertificate issued={issued} onClose={() => setIssued(null)} />
    </Stack>
  );
}
