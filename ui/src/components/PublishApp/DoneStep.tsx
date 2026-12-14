// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Anchor, Stack, Text } from "@mantine/core";
import { IconAlertTriangle, IconCheck } from "@tabler/icons-react";
import { Link } from "@tanstack/react-router";
import type { PublishResult } from "../../services/gen/gateon/v1/publish_pb";
import { StepList } from "./ReviewStep";

/** Step 4: what happened. */
export function DoneStep({ result }: { result: PublishResult }) {
  const mutualTls = result.ok && result.steps.some((s) => s.kind === "mutual_tls" && s.outcome === "done");
  return (
    <Stack gap="md">
      {result.ok ? (
        <Alert color="green" icon={<IconCheck size={16} />} title="Published">
          <Text size="sm">
            Your app is at{" "}
            {result.url.startsWith("https://") ? (
              <Anchor href={result.url} target="_blank" rel="noopener noreferrer">
                {result.url}
              </Anchor>
            ) : (
              result.url
            )}
            . A new DNS record can take a few minutes to reach everyone.
          </Text>
          {mutualTls && (
            <Text size="sm" mt="xs">
              Mutual TLS is on, so Gateon reaches an instance only once it serves its own certificate. Download each one on the{" "}
              <Anchor component={Link} to="/services">
                Services page
              </Anchor>
              .
            </Text>
          )}
        </Alert>
      ) : (
        <Alert color="red" icon={<IconAlertTriangle size={16} />} title="Not published">
          <Text size="sm">{result.error || "A step failed."}</Text>
          {result.rolledBack && (
            <Text size="sm" mt="xs">
              Gateon removed what this publish had created. Nothing is left half done.
            </Text>
          )}
        </Alert>
      )}
      <StepList steps={result.steps} />
    </Stack>
  );
}
