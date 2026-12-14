// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Stack, MultiSelect, Select, Divider, SegmentedControl, Input } from "@mantine/core";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { notifications } from "@mantine/notifications";
import { apiFetch, getApiErrorMessage } from "../../hooks/useGateon";
import { useMiddlewarePresets } from "../../hooks/useGateon";
import type { RouteFormApi } from "./RoutingConfig";
import type { Middleware } from "../../types/gateon";
import { policyDescription } from "./policyOptions";
import { certificateModeOf, withCertificateMode, type CertificateMode } from "./routePayload";

/** What each certificate choice does, in the words the Publish an app wizard uses. */
const CERTIFICATE_HELP: Record<CertificateMode, string> = {
  auto: "On Cloudflare: Cloudflare Origin CA when proxied, Let's Encrypt over DNS-01 when DNS only, issued when you save. Elsewhere: Let's Encrypt over HTTP-01. Gateon renews it.",
  acme: "Let's Encrypt over HTTP-01, obtained on the first visit; port 80 must reach this gateway.",
  choose: "Serve certificates you manage yourself.",
};

export function PipelineConfig({
  form,
  routeType,
  middlewareOptions,
  tlsOptOptions,
  certOptions,
}: {
  form: RouteFormApi;
  routeType: string;
  middlewareOptions: { value: string; label: string }[];
  tlsOptOptions: { value: string; label: string }[];
  certOptions: { value: string; label: string }[];
}) {
  const queryClient = useQueryClient();
  const { data: presets } = useMiddlewarePresets();
  const [presetValue, setPresetValue] = useState<string | null>(null);

  const applyPresetMutation = useMutation({
    mutationFn: async (presetId: string) => {
      const preset = presets?.find((p) => p.id === presetId);
      if (!preset) throw new Error("Preset not found");

      const ids: string[] = [];
      for (let i = 0; i < preset.middlewares.length; i++) {
        const item = preset.middlewares[i];
        const mw: Middleware = {
          id: "",
          name: `${preset.name} - ${item.name} ${Date.now()}`,
          type: item.type,
          config: item.config,
        };
        const res = await apiFetch("/v1/middlewares", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(mw),
        });
        if (!res.ok) throw new Error(await res.text());
        const saved = await res.json();
        ids.push(saved.id);
      }
      return ids;
    },
    onSuccess: (ids) => {
      const current = form.state.values.middlewares || [];
      form.setFieldValue("middlewares", [...current, ...ids]);
      queryClient.invalidateQueries({ queryKey: ["middlewares"] });
      setPresetValue(null); // reset so user can apply same preset again
      notifications.show({
        title: "Preset Applied",
        message: `Added ${ids.length} middlewares to this route.`,
        color: "green",
      });
    },
    onError: (err: unknown) => {
      notifications.show({
        title: "Preset Failed",
        message: getApiErrorMessage(err),
        color: "red",
      });
    },
  });

  return (
    <Stack gap="md" mt="xl">
      {/* Presets attach HTTP middlewares (ratelimit, inflightreq, buffering), which a TCP or UDP route never runs. */}
      {presets && presets.length > 0 && routeType !== "tcp" && routeType !== "udp" && (
        <Select
          label="Add Protection Preset"
          description="Creates and attaches middlewares (ratelimit, inflightreq, buffering) to this route"
          placeholder="Choose a preset..."
          data={presets.map((p) => ({ value: p.id, label: p.name }))}
          value={presetValue}
          onChange={(v) => {
            setPresetValue(v);
            if (v) applyPresetMutation.mutate(v);
          }}
          clearable
          disabled={applyPresetMutation.isPending}
        />
      )}
      <form.Field
        name="middlewares"
        children={(field: any) => (
          <MultiSelect
            label="Policies"
            description={policyDescription(routeType)}
            data={middlewareOptions}
            value={field.state.value}
            onBlur={field.handleBlur}
            onChange={(v) => field.handleChange(v)}
            placeholder="Select policies"
            searchable
          />
        )}
      />

      <Divider label="TLS" labelPosition="center" my="sm" />

      <form.Field
        name="tls"
        children={(field: any) => {
          const mode = certificateModeOf(field.state.value);
          return (
            <Stack gap="xs">
              <Input.Wrapper label="Certificate" description={CERTIFICATE_HELP[mode]}>
                <SegmentedControl
                  fullWidth
                  mt="xs"
                  value={mode}
                  onChange={(v) => field.handleChange(withCertificateMode(field.state.value || { certificateIds: [] }, v as CertificateMode))}
                  data={[
                    { value: "auto", label: "Automatic" },
                    { value: "acme", label: "Let's Encrypt" },
                    { value: "choose", label: "Choose a certificate" },
                  ]}
                />
              </Input.Wrapper>
              {mode === "choose" && (
                <MultiSelect
                  label="Certificates"
                  description="Ones you uploaded or pasted on the TLS page."
                  data={certOptions}
                  value={field.state.value?.certificateIds || []}
                  onBlur={field.handleBlur}
                  onChange={(v) => field.handleChange({ ...(field.state.value || {}), certificateIds: v })}
                  placeholder="Select certificates"
                  clearable
                />
              )}
            </Stack>
          );
        }}
      />

      <form.Field
        name="tls.optionId"
        children={(field: any) => (
          <Select
            label="TLS versions and ciphers"
            description="A TLS option from the TLS page. Empty uses the gateway's default."
            data={tlsOptOptions}
            value={field.state.value || ""}
            onBlur={field.handleBlur}
            onChange={(v) => field.handleChange(v || "")}
            placeholder="Default policy"
            clearable
          />
        )}
      />
    </Stack>
  );
}
