// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Button, Code, Group, Modal, Stack, Tabs, Text } from "@mantine/core";
import { IconAlertTriangle, IconDownload } from "@tabler/icons-react";
import type { IssueServiceInstanceCertificateResponse } from "../../services/gen/gateon/v1/service_pb";
import { fileStem, goSnippet, nginxSnippet, saveText } from "./serviceMtls";

interface IssuedCertificateProps {
  /** The answer to issuing, which holds the only copy of the key; null closes. */
  issued: { response: IssueServiceInstanceCertificateResponse; port: string } | null;
  onClose: () => void;
}

/**
 * The certificate just issued to one instance, with its key. The gateway
 * does not keep the key: closing this forgets it, and the instance needs a
 * new certificate if it is lost.
 */
export function IssuedCertificate({ issued, onClose }: IssuedCertificateProps) {
  const res = issued?.response;
  const instance = res?.certificate?.instance ?? "";
  const stem = fileStem(instance);
  return (
    <Modal opened={issued !== null} onClose={onClose} title={`Certificate for ${instance}`} size="lg" centered radius="md">
      {res && issued && (
        <Stack gap="md">
          <Alert color="yellow" icon={<IconAlertTriangle size={16} />} title="Save the key now">
            <Text size="sm">
              Gateon does not keep it. If it is lost, issue a new certificate and revoke this one.
            </Text>
          </Alert>
          <Group gap="xs">
            <Button size="xs" variant="light" leftSection={<IconDownload size={14} />} onClick={() => saveText(`${stem}.crt`, res.certificatePem)}>
              {stem}.crt
            </Button>
            <Button size="xs" variant="light" leftSection={<IconDownload size={14} />} onClick={() => saveText(`${stem}.key`, res.privateKeyPem)}>
              {stem}.key
            </Button>
            <Button size="xs" variant="light" leftSection={<IconDownload size={14} />} onClick={() => saveText("gateon-ca.crt", res.caCertificatePem)}>
              gateon-ca.crt
            </Button>
          </Group>
          <Text size="sm">
            The instance serves its certificate and key, and accepts only clients that gateon-ca.crt signed. For example:
          </Text>
          <Tabs defaultValue="nginx">
            <Tabs.List>
              <Tabs.Tab value="nginx">nginx</Tabs.Tab>
              <Tabs.Tab value="go">Go</Tabs.Tab>
            </Tabs.List>
            <Tabs.Panel value="nginx" pt="xs">
              <Code block>{nginxSnippet(stem, issued.port)}</Code>
            </Tabs.Panel>
            <Tabs.Panel value="go" pt="xs">
              <Code block>{goSnippet(stem, issued.port)}</Code>
            </Tabs.Panel>
          </Tabs>
          <Group justify="flex-end">
            <Button onClick={onClose}>Done</Button>
          </Group>
        </Stack>
      )}
    </Modal>
  );
}
