// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useMemo } from "react";
import { Alert, Anchor, Box, Card, Group, ScrollArea, Skeleton, Stack, Text } from "@mantine/core";
import { IconAlertTriangle } from "@tabler/icons-react";
import { useSecurityIncidents } from "../../hooks/useSecurityIncidents";
import { getSeverityColor } from "../../utils/security";
import { buildMitreMatrix, type MatrixTechnique } from "./mitreTactics";
import classes from "./MitreMatrix.module.css";

const TECHNIQUE_ID = /^T\d{4}(\.\d{3})?$/;

/** The public ATT&CK page for a technique, only for an ID of the documented shape. */
function techniqueUrl(id: string): string | null {
  if (!TECHNIQUE_ID.test(id)) return null;
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}

function TechniqueCell({ technique }: { technique: MatrixTechnique }) {
  const url = techniqueUrl(technique.id);
  const color = getSeverityColor(technique.severity);
  return (
    <Box className={classes.cell} style={{ borderLeftColor: `var(--mantine-color-${color}-6)` }}>
      <Group justify="space-between" gap={4} wrap="nowrap">
        {url ? (
          <Anchor href={url} target="_blank" rel="noopener noreferrer" className={classes.id}>
            {technique.id}
          </Anchor>
        ) : (
          <Text className={classes.id}>{technique.id}</Text>
        )}
        <Text size="xs" c="dimmed">
          {technique.incidents}
        </Text>
      </Group>
      <Text size="sm" lh={1.35}>
        {technique.name}
      </Text>
    </Box>
  );
}

/**
 * Which ATT&CK techniques the gateway's correlated incidents map to, by
 * tactic. Every name and ID is the gateway's own mapping, rendered as text.
 */
export function MitreMatrix() {
  const { data, isLoading, error } = useSecurityIncidents(200);
  const columns = useMemo(() => buildMitreMatrix(data?.incidents ?? []), [data?.incidents]);
  const observed = columns.filter((c) => c.techniques.length > 0).length;

  return (
    <Card p={0}>
      <Group justify="space-between" p="md" pb="sm" wrap="wrap">
        <Stack gap={2}>
          <Text fw={600}>MITRE ATT&amp;CK</Text>
          <Text size="sm" c="dimmed">
            Techniques seen in correlated incidents, by tactic. The number is how many incidents carried it.
          </Text>
        </Stack>
        {data && (
          <Text size="sm" c="dimmed">
            {observed} of {columns.length} tactics observed
          </Text>
        )}
      </Group>
      {isLoading ? (
        <Skeleton h={180} m="md" mt={0} />
      ) : error ? (
        <Alert color="red" icon={<IconAlertTriangle size={16} />} m="md" mt={0}>
          Incidents could not be loaded, so the matrix is empty. It retries on its own.
        </Alert>
      ) : (
        <ScrollArea type="auto" offsetScrollbars>
          <div className={classes.grid} role="table" aria-label="ATT&CK techniques by tactic">
            {columns.map((col) => (
              <div key={col.tactic} className={classes.column} role="row" data-empty={col.techniques.length === 0 || undefined}>
                <div className={classes.tactic} role="columnheader">
                  {col.tactic}
                </div>
                <Stack gap={6} role="cell">
                  {col.techniques.length === 0 ? (
                    <Text size="xs" c="dimmed">
                      Not observed
                    </Text>
                  ) : (
                    col.techniques.map((t) => <TechniqueCell key={t.id} technique={t} />)
                  )}
                </Stack>
              </div>
            ))}
          </div>
        </ScrollArea>
      )}
    </Card>
  );
}
