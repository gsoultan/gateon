// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Badge, Tooltip } from "@mantine/core";
import type { ManagedCertificate } from "../../services/gen/gateon/v1/publish_pb";
import { managedSummary } from "./managedCertificate";

/** Marks a certificate entry the gateway obtained and renews itself; nothing for any other. */
export function ManagedBadge({ managed }: { managed: ManagedCertificate | undefined }) {
  if (!managed) return null;
  const s = managedSummary(managed);
  return (
    // Focusable, so the reason a renewal failed is readable from the keyboard too.
    <Tooltip label={s.detail} multiline w={280} events={{ hover: true, focus: true, touch: true }}>
      <Badge size="xs" variant="light" color={s.failing ? "red" : "brand"} tabIndex={0} aria-label={`${s.label}: ${s.detail}`}>
        {s.label}
      </Badge>
    </Tooltip>
  );
}
