// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useState } from "react";
import {
  Accordion,
  ActionIcon,
  Anchor,
  Button,
  Group,
  Paper,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  TextInput,
  Textarea,
} from "@mantine/core";
import { IconPlus, IconX } from "@tabler/icons-react";
import { useServices } from "../../hooks/useGateon";
import { MAX_INSTANCES } from "../instanceList";
import { PROTOCOLS, splitInstances, type Protocol, type PublishForm } from "./publishRequest";

const LB_POLICIES = [
  { value: "round_robin", label: "Round robin" },
  { value: "least_conn", label: "Fewest connections" },
  { value: "weighted_round_robin", label: "Weighted round robin" },
  { value: "intelligent", label: "Fastest response" },
];

interface StepProps {
  form: PublishForm;
  set: (patch: Partial<PublishForm>) => void;
}

/** Step 2: where the app runs. */
export function ServiceStep({ form, set }: StepProps) {
  const [pasting, setPasting] = useState(false);
  const [pasted, setPasted] = useState("");
  const { data: services, isLoading, isError } = useServices();
  const grpc = form.protocol === "h2c" || form.protocol === "h2";

  const setInstance = (i: number, value: string) =>
    set({ instances: form.instances.map((v, j) => (j === i ? value : v)) });
  const removeInstance = (i: number) => {
    const next = form.instances.filter((_, j) => j !== i);
    set({ instances: next.length ? next : [""] });
  };
  const addPasted = () => {
    const kept = form.instances.filter((i) => i.trim());
    set({ instances: [...kept, ...splitInstances(pasted)].slice(0, MAX_INSTANCES) });
    setPasted("");
    setPasting(false);
  };

  return (
    <Stack gap="lg">
      <Stack gap={2}>
        <Text fw={600}>Service</Text>
        <Text size="sm" c="dimmed">
          The app on your private network that Gateon sends traffic to.
        </Text>
      </Stack>
      <SegmentedControl
        fullWidth
        data={[
          { value: "new", label: "New service" },
          { value: "existing", label: "Use an existing service" },
        ]}
        value={form.serviceMode}
        onChange={(v) => set({ serviceMode: v as PublishForm["serviceMode"] })}
      />

      {form.serviceMode === "existing" ? (
        <Select
          label="Service"
          placeholder={isLoading ? "Loading services…" : "Choose a service"}
          data={(services?.services || []).map((s) => ({ value: s.id, label: s.name || s.id }))}
          value={form.existingServiceId || null}
          onChange={(v) => set({ existingServiceId: v || "" })}
          error={isError ? "The services could not be loaded." : undefined}
          nothingFoundMessage="No services yet"
          searchable
        />
      ) : (
        <Paper withBorder radius="md" p="md">
          <Stack gap="md">
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <Select
                label="Protocol"
                data={PROTOCOLS.map((p) => ({ value: p.value, label: p.label }))}
                value={form.protocol}
                allowDeselect={false}
                onChange={(v) => v && set({ protocol: v as Protocol })}
              />
              <TextInput
                label="Port"
                placeholder="8080"
                inputMode="numeric"
                value={form.port}
                onChange={(e) => set({ port: e.currentTarget.value.replace(/\D/g, "").slice(0, 5) })}
              />
            </SimpleGrid>
            {grpc && (
              <Text size="xs" c="dimmed">
                Browsers reach it over gRPC-Web, which Gateon turns into gRPC; apps and devices use gRPC directly.
              </Text>
            )}

            <Stack gap="xs">
              <Stack gap={2}>
                <Text size="sm" fw={500}>
                  Instances
                </Text>
                <Text size="xs" c="dimmed">
                  The IP of each copy of your app. One is fine. Add :port to one that listens elsewhere.
                </Text>
              </Stack>
              {form.instances.map((value, i) => (
                <Group key={i} gap="xs" wrap="nowrap">
                  <TextInput
                    style={{ flex: 1 }}
                    placeholder="10.0.0.12"
                    aria-label={`Instance ${i + 1}`}
                    value={value}
                    onChange={(e) => setInstance(i, e.currentTarget.value.trim())}
                  />
                  <ActionIcon variant="subtle" color="gray" aria-label={`Remove instance ${i + 1}`} onClick={() => removeInstance(i)}>
                    <IconX size={16} />
                  </ActionIcon>
                </Group>
              ))}
              <Group gap="md">
                <Button
                  variant="subtle"
                  size="compact-sm"
                  leftSection={<IconPlus size={14} />}
                  disabled={form.instances.length >= MAX_INSTANCES}
                  onClick={() => set({ instances: [...form.instances, ""] })}
                >
                  Add instance
                </Button>
                <Anchor component="button" type="button" size="sm" onClick={() => setPasting((v) => !v)}>
                  Paste a list
                </Anchor>
              </Group>
              {pasting && (
                <Stack gap="xs">
                  <Textarea
                    autosize
                    minRows={3}
                    placeholder={"10.0.0.12\n10.0.0.13\n10.0.0.14"}
                    aria-label="Instances, one per line"
                    value={pasted}
                    onChange={(e) => setPasted(e.currentTarget.value)}
                  />
                  <Group justify="flex-end">
                    <Button size="xs" variant="light" onClick={addPasted} disabled={!pasted.trim()}>
                      Add these
                    </Button>
                  </Group>
                </Stack>
              )}
            </Stack>

            <TextInput
              label="Health check path"
              description={
                grpc
                  ? "Leave empty: Gateon asks the gRPC health service, or checks the port answers."
                  : "No health endpoint? Leave it empty: Gateon checks that each instance's port answers."
              }
              placeholder="e.g. /healthz"
              value={form.healthCheckPath}
              onChange={(e) => set({ healthCheckPath: e.currentTarget.value })}
            />

            <Switch
              label="Mutual TLS to the app"
              description="Gateon proves itself to each instance with its own certificate, and checks theirs. After publishing, download each instance's certificate from the Services page."
              checked={form.mutualTls}
              onChange={(e) => set({ mutualTls: e.currentTarget.checked })}
            />

            <Accordion variant="contained">
              <Accordion.Item value="more">
                <Accordion.Control>More: service name, load balancing</Accordion.Control>
                <Accordion.Panel>
                  <SimpleGrid cols={{ base: 1, sm: 2 }}>
                    <TextInput
                      label="Service name"
                      description="Empty: named after the domain."
                      value={form.serviceName}
                      onChange={(e) => set({ serviceName: e.currentTarget.value })}
                    />
                    <Select
                      label="Load balancing"
                      data={LB_POLICIES}
                      value={form.loadBalancerPolicy}
                      allowDeselect={false}
                      onChange={(v) => v && set({ loadBalancerPolicy: v })}
                    />
                  </SimpleGrid>
                </Accordion.Panel>
              </Accordion.Item>
            </Accordion>
          </Stack>
        </Paper>
      )}
    </Stack>
  );
}
