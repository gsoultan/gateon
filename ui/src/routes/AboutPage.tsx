// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Anchor, Card, Divider, Group, Image, SimpleGrid, Skeleton, Stack, Text, Title } from "@mantine/core";
import { Link } from "@tanstack/react-router";
import { PageHeader, linkSearch } from "../components/layout";
import { StatusChip } from "../components/status";
import { installKindLabel, updateView, type UpdateView } from "../components/settings/update/updateView";
import type { StatusState } from "../components/status";
import { useGateonStatus } from "../hooks/useGateon";
import { useUpdateStatus } from "../hooks/useUpdateStatus";

export const COPYRIGHT_HOLDER = "Gembit Soultan Shirazi";
export const COPYRIGHT_EMAIL = "gembit.soultan@gmail.com";
export const COPYRIGHT_YEAR = 2026;

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <Stack gap={2}>
      <Text size="sm" c="dimmed">
        {label}
      </Text>
      <Text size="sm" component="div">
        {children}
      </Text>
    </Stack>
  );
}

const TONE_STATE: Record<UpdateView["tone"], StatusState> = {
  green: "up",
  blue: "degraded",
  yellow: "degraded",
  red: "down",
  gray: "unknown",
};

/** What this gateway is, which version runs, and who owns it. */
function VersionCard() {
  const { data: status, isLoading, isError } = useGateonStatus();
  const { data: update } = useUpdateStatus();
  const version = update?.currentVersion || status?.version;
  return (
    <Card>
      <Group gap="md" wrap="nowrap" mb="lg">
        <Image src="/gateon-logo.svg" alt="" w={40} h={40} />
        <Stack gap={0}>
          <Title order={2} fz={18}>
            Gateon
          </Title>
          <Text size="sm" c="dimmed">
            API gateway and web application firewall
          </Text>
        </Stack>
      </Group>
      {isLoading ? (
        <Skeleton h={60} />
      ) : (
        <SimpleGrid cols={{ base: 1, xs: 3 }} spacing="lg">
          <Fact label="Version">{version || (isError ? "Not available" : "Unknown")}</Fact>
          <Fact label="Install">{update ? installKindLabel(update.installKind) : "Unknown"}</Fact>
          <Fact label="Updates">
            {!update ? (
              <StatusChip state="unknown" label="Not checked" />
            ) : update.updateAvailable ? (
              <Anchor component={Link} to="/settings" search={linkSearch({ tab: "updates" })} size="sm">
                v{update.latestVersion} is available
              </Anchor>
            ) : (
              <UpdateChip view={updateView(update)} />
            )}
          </Fact>
        </SimpleGrid>
      )}
    </Card>
  );
}

/** The same words the Updates card uses, so the two never disagree. */
function UpdateChip({ view }: { view: UpdateView }) {
  return <StatusChip state={TONE_STATE[view.tone]} label={view.title} reason={view.detail} />;
}

function CopyrightCard() {
  return (
    <Card>
      <Text fw={600} mb={4}>
        Copyright and ownership
      </Text>
      <Text size="sm" mb="md">
        The Gateon server, its dashboard and its detection engine are the work of {COPYRIGHT_HOLDER}, who
        owns the copyright in them.
      </Text>
      <Text size="sm" ff="monospace" mb="md">
        Copyright © {COPYRIGHT_YEAR} {COPYRIGHT_HOLDER} &lt;{COPYRIGHT_EMAIL}&gt;. All rights reserved.
      </Text>
      <Divider mb="md" />
      <Stack gap="sm">
        <Fact label="Owner">
          {COPYRIGHT_HOLDER} ·{" "}
          <Anchor href={`mailto:${COPYRIGHT_EMAIL}`} size="sm">
            {COPYRIGHT_EMAIL}
          </Anchor>
        </Fact>
        <Fact label="License">
          MIT. You may use, copy, modify and distribute the software, provided the copyright notice and the
          license text stay with every copy. The software comes with no warranty.
        </Fact>
        <Fact label="Source">
          <Anchor href="https://github.com/gsoultan/gateon" target="_blank" rel="noopener noreferrer" size="sm">
            github.com/gsoultan/gateon
          </Anchor>
        </Fact>
      </Stack>
    </Card>
  );
}

export default function AboutPage() {
  return (
    <Stack gap="lg" maw={760}>
      <PageHeader title="About" description="The version this gateway runs, and who owns it." />
      <VersionCard />
      <CopyrightCard />
      <Text size="sm" c="dimmed">
        Read the <Anchor component={Link} to="/docs" size="sm">documentation</Anchor>, or manage versions in{" "}
        <Anchor component={Link} to="/settings" search={linkSearch({ tab: "updates" })} size="sm">
          Settings › Updates
        </Anchor>
        .
      </Text>
    </Stack>
  );
}
