// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import type { ReactNode } from "react";
import { Paper, Stack, Text } from "@mantine/core";

interface StatTileProps {
  label: string;
  /** Already formatted; a number nobody has yet is "–", never 0. */
  value: ReactNode;
  hint?: ReactNode;
}

/** One number with its name, the same size and weight everywhere it appears. */
export function StatTile({ label, value, hint }: StatTileProps) {
  return (
    <Paper withBorder px="md" py={14} radius="lg">
      <Stack gap={2}>
        <Text size="sm" c="dimmed">
          {label}
        </Text>
        <Text fz={24} fw={600} style={{ fontVariantNumeric: "tabular-nums", lineHeight: 1.25, letterSpacing: "-0.01em" }}>
          {value}
        </Text>
        {hint && (
          <Text size="sm" c="dimmed">
            {hint}
          </Text>
        )}
      </Stack>
    </Paper>
  );
}
