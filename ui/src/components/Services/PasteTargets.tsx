// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Anchor, Button, Group, Stack, Textarea, TextInput } from "@mantine/core";
import { pastedTargets } from "../serviceFormRules";

// PasteTargets adds many targets at once from a plain list of addresses, the
// way the Publish an app wizard takes a service's instances.
export function PasteTargets({
  backendType,
  protocol,
  disabled,
  onAdd,
}: {
  backendType: string | undefined;
  protocol: string | undefined;
  disabled: boolean;
  onAdd: (urls: string[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [port, setPort] = useState("");
  const [error, setError] = useState<string | null>(null);

  const add = () => {
    const r = pastedTargets(text, port, backendType, protocol);
    if (r.error) {
      setError(r.error);
      return;
    }
    onAdd(r.urls);
    setText("");
    setError(null);
    setOpen(false);
  };

  return (
    <Stack gap="xs">
      <Anchor component="button" type="button" size="sm" disabled={disabled} onClick={() => setOpen((v) => !v)}>
        Paste a list
      </Anchor>
      {open && (
        <Stack gap="xs">
          <Textarea
            autosize
            minRows={3}
            placeholder={"10.0.0.12\n10.0.0.13\n10.0.0.14"}
            aria-label="Addresses, one per line"
            description="One address per line, or separated by commas. An address with its own port keeps it."
            value={text}
            onChange={(e) => setText(e.currentTarget.value)}
            error={error}
          />
          <Group align="flex-end" justify="space-between">
            <TextInput
              label="Port"
              placeholder="8080"
              w={120}
              inputMode="numeric"
              value={port}
              onChange={(e) => setPort(e.currentTarget.value)}
            />
            <Button size="xs" variant="light" onClick={add} disabled={!text.trim()}>
              Add these
            </Button>
          </Group>
        </Stack>
      )}
    </Stack>
  );
}
