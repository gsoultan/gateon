// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import {
  Alert,
  Stack,
  TextInput,
  Textarea,
  Switch,
  NumberInput,
  Group,
  Text,
  Button,
  Select,
  FileButton,
  ActionIcon,
  Divider,
  TagsInput,
  MultiSelect,
} from "@mantine/core";
import { useState } from "react";
import { IconPlus, IconTrash } from "@tabler/icons-react";

import { apiFetch, getCloudflareIPs } from "../../hooks/useGateon";
import { StoredSecretInput } from "../settings/StoredSecretInput";
import { WAF_APP_PROFILES } from "../../types/gateon";
import {
  AI_AGENT_POLICY_OPTIONS,
  AI_AGENTS_HELP,
  BROWSER_HEADER_CHECK_HELP,
  JS_CHALLENGE_HELP,
} from "./botManagementCopy";
import {
  AUDIT_ONLY_HELP,
  CORPUS_SAMPLE_HELP,
  DLP_ACTION_HELP,
  WEBSOCKET_AUDIT_ONLY_NOTE,
  WEBSOCKET_INSPECTION_HELP,
  WEBSOCKET_LIMIT_HELP,
} from "./wafCopy";
import { ClientAddressNote } from "./RatelimitConfigEditor";
import { OpenApiSpecFields } from "./OpenApiSpecFields";
import { AdvisoryReviewFields } from "./AdvisoryReviewFields";
import { tlsBindingProblem, xfccProblem } from "./middlewareConfigProblems";
import { ipListError } from "./ipList";
import { routeSwitchOn, useEffectiveWaf, type EffectiveWaf } from "../../hooks/useEffectiveWaf";

interface EditorProps {
  config: Record<string, string>;
  updateConfig: (key: string, value: string) => void;
}

export function WAFConfigEditor({ config, updateConfig }: EditorProps) {
  const effective = useEffectiveWaf();
  return (
    <WAFConfigFields
      config={config}
      updateConfig={updateConfig}
      global={effective.data?.global}
      globalUnreadable={effective.isError}
    />
  );
}

interface WAFConfigFieldsProps extends EditorProps {
  /** What the global WAF runs, from GET /v1/waf/effective; undefined while loading. */
  global: EffectiveWaf | undefined;
  globalUnreadable: boolean;
}

// The route WAF form. The switches show the gateway's merge rule (ADR 0044): a
// key this route sets wins, a key it leaves out is what the global WAF runs,
// so an untouched switch reads as the route will actually run it.
export function WAFConfigFields({ config, updateConfig, global, globalUnreadable }: WAFConfigFieldsProps) {
  const globalOn = global !== undefined && global.mode !== "off";
  const isEnabled = (key: string) => routeSwitchOn(config, key, global).on;
  const from = (key: string, text: string) =>
    routeSwitchOn(config, key, global).inherited ? `${text} (as the global WAF runs it)` : text;
  const toggle = (key: string, val: boolean) => updateConfig(key, val ? "true" : "false");
  const auditOnly =
    config.audit_only !== undefined && config.audit_only.trim() !== ""
      ? config.audit_only.trim().toLowerCase() === "true"
      : globalOn && global?.mode === "audit_only";

  return (
    <Stack gap="md">
      <Text size="xs" c="dimmed">
        {globalOn
          ? "The global WAF is on. On a route with this middleware it is replaced by this WAF, which starts from what the global WAF runs: a switch you leave alone is inherited, and one you change adds to or narrows protection on this route only."
          : "The global WAF is off, so this WAF is the only one on its routes. Switch the global WAF on in Settings under Global WAF Settings to protect every route."}
      </Text>
      {globalUnreadable && (
        <Text size="xs" c="red">
          Could not read the global WAF, so untouched switches show the route defaults.
        </Text>
      )}

      <Divider label="Protection Categories" labelPosition="center" />
      <Group grow>
        <Stack gap="xs">
          <Switch
            label="SQL Injection"
            description={from("sqli", "Detects common SQL injection attacks")}
            checked={isEnabled("sqli")}
            onChange={(e) => toggle("sqli", e.currentTarget.checked)}
          />
          <Switch
            label="Cross-Site Scripting (XSS)"
            description={from("xss", "Detects XSS injection attempts")}
            checked={isEnabled("xss")}
            onChange={(e) => toggle("xss", e.currentTarget.checked)}
          />
          <Switch
            label="Local/Remote File Inclusion"
            description={from("lfi", "Detects LFI/RFI attacks")}
            checked={isEnabled("lfi")}
            onChange={(e) => toggle("lfi", e.currentTarget.checked)}
          />
          <Switch
            label="Remote Code Execution"
            description={from("rce", "Detects RCE and shell commands")}
            checked={isEnabled("rce")}
            onChange={(e) => toggle("rce", e.currentTarget.checked)}
          />
        </Stack>
        <Stack gap="xs">
          <Switch
            label="Scanner Detection"
            description={from("scanner", "Blocks known vulnerability scanners")}
            checked={isEnabled("scanner")}
            onChange={(e) => toggle("scanner", e.currentTarget.checked)}
          />
          <Switch
            label="Protocol Enforcement"
            description={from("protocol", "Enforces strict HTTP protocol compliance")}
            checked={isEnabled("protocol")}
            onChange={(e) => toggle("protocol", e.currentTarget.checked)}
          />
          <Switch
            label="PHP Injection"
            description={from("php", "Detects PHP-specific injection attacks")}
            checked={isEnabled("php")}
            onChange={(e) => toggle("php", e.currentTarget.checked)}
          />
          <Switch
            label="NodeJS Attacks"
            description={from("nodejs", "Detects NodeJS-specific injection attacks")}
            checked={isEnabled("nodejs")}
            onChange={(e) => toggle("nodejs", e.currentTarget.checked)}
          />
          <Switch
            label="Java Injection"
            description={from("java", "Detects Java-specific injection attacks")}
            checked={isEnabled("java")}
            onChange={(e) => toggle("java", e.currentTarget.checked)}
          />
          <Switch
            label="WordPress Protection"
            description={from("wordpress", "Detects WP-specific attacks and probes")}
            checked={isEnabled("wordpress")}
            onChange={(e) => toggle("wordpress", e.currentTarget.checked)}
          />
        </Stack>
      </Group>

      <Divider label="Advanced Protections" labelPosition="center" />
      <Group grow align="start">
        <Stack gap="xs">
          <Switch
            label="Behavioural Reputation"
            description={from(
              "ip_reputation",
              "Refuse clients whose reputation here has fallen below 20. Threat-feed listings are refused on every route by Settings > Advanced Security > IP Reputation, with or without this",
            )}
            checked={isEnabled("ip_reputation")}
            onChange={(e) => toggle("ip_reputation", e.currentTarget.checked)}
          />
          <Switch
            label="Malware Detection"
            description={from("malware_detection", "Detect common malware and web shell patterns")}
            checked={isEnabled("malware_detection")}
            onChange={(e) => toggle("malware_detection", e.currentTarget.checked)}
          />
          <Switch
            label="Ransomware Detection"
            description={from("ransomware_detection", "Detect ransomware file extension uploads")}
            checked={isEnabled("ransomware_detection")}
            onChange={(e) => toggle("ransomware_detection", e.currentTarget.checked)}
          />
        </Stack>
        <Stack gap="xs">
          <Switch
            label="Data Loss Prevention (DLP)"
            description={from("dlp", "Detect card numbers, credentials and stack traces leaking in responses")}
            checked={isEnabled("dlp")}
            onChange={(e) => toggle("dlp", e.currentTarget.checked)}
          />
          {isEnabled("dlp") && (
            <Select
              label="When a leak is found"
              description={DLP_ACTION_HELP}
              data={[
                { value: "block", label: "Block — refuse the whole response (default)" },
                { value: "redact", label: "Redact — remove the finding, send the rest" },
                { value: "audit", label: "Audit — record it, send the response untouched" },
              ]}
              value={config.dlp_action || "block"}
              onChange={(value) => updateConfig("dlp_action", value || "block")}
              allowDeselect={false}
            />
          )}
          <Text size="xs" c="dimmed">
            Behavioral profiling and impossible-travel detection run for the whole
            gateway and are configured in Settings under Advanced Security.
          </Text>
        </Stack>
      </Group>

      <Divider label="Fast-Path Entropy" labelPosition="center" />
      <Group grow align="start">
        <Stack gap="xs">
          <Switch
            label="Enable Entropy Check"
            description="Fast-path detection of obfuscated payloads (shellcode/malware)"
            checked={config.disable_entropy !== "true"}
            onChange={(e) =>
              updateConfig(
                "disable_entropy",
                e.currentTarget.checked ? "false" : "true"
              )
            }
          />
        </Stack>
        <Stack gap="xs">
          <NumberInput
            label="Entropy Threshold"
            description="Threshold for entropy check (0.0-8.0). Default: 5.8"
            decimalScale={1}
            step={0.1}
            value={parseFloat(config.entropy_threshold) || 5.8}
            onChange={(val) =>
              updateConfig("entropy_threshold", (val ?? 5.8).toString())
            }
            min={0}
            max={8}
            disabled={config.disable_entropy === "true"}
          />
        </Stack>
      </Group>

      <Divider label="CRS Settings" labelPosition="center" />
      <Group grow>
        <NumberInput
          label="Paranoia Level"
          description="CRS paranoia 1-4. Higher = stricter."
          value={parseInt(config.paranoia_level) || (globalOn ? (global?.paranoiaLevel ?? 1) : 1)}
          onChange={(val) => updateConfig("paranoia_level", (val ?? 1).toString())}
          min={1}
          max={4}
        />
        <NumberInput
          label="Anomaly Threshold"
          description="Score required to block. Default: 5"
          value={parseInt(config.anomaly_threshold) || 5}
          onChange={(val) => updateConfig("anomaly_threshold", (val ?? 5).toString())}
          min={1}
        />
      </Group>

      <Divider label="Application Tuning" labelPosition="center" />
      {/*
        These two keys are written snake_case because that is what the
        gateway reads (internal/middleware/waf.go parses cfg["app_profiles"]
        and cfg["ssrf_protection"]), and it is what persisted route configs
        already use. Several older controls in this editor write camelCase
        for multi-word keys and therefore never reach the parser; do not copy
        that pattern here.
      */}
      <MultiSelect
        label="Platform Profiles"
        description="Platforms behind this route. Each suppresses the false positives that platform
          generates against itself, scoped to a named rule on a named path and field. Nothing is
          disabled globally."
        placeholder={config.app_profiles ? undefined : "None — the default ruleset, untuned"}
        data={WAF_APP_PROFILES}
        value={config.app_profiles ? config.app_profiles.split(",").filter(Boolean) : []}
        onChange={(v) => updateConfig("app_profiles", v.join(","))}
        clearable
        searchable
      />
      <Switch
        label="SSRF Parameter Protection"
        description="Block an off-origin URL in a parameter the server fetches (url, webhook, feed).
          Leave off if this route accepts user-supplied URLs by design — registering a webhook is the
          same request shape as the attack. Off-origin user redirects are always blocked regardless."
        checked={config.ssrf_protection === "true"}
        onChange={(e) => updateConfig("ssrf_protection", e.currentTarget.checked ? "true" : "false")}
      />
      <Switch
        label="This route hosts git (smart HTTP)"
        description="Let git push and fetch bodies through uninspected, so a packfile larger than the
          body limit is not refused. Only for a route in front of a git server: any client can claim
          to be git, so on other routes this lets request bodies past the WAF. The request line and
          headers are still inspected."
        checked={config.git_smart_http === "true"}
        onChange={(e) => updateConfig("git_smart_http", e.currentTarget.checked ? "true" : "false")}
      />

      <Divider label="WebSocket" labelPosition="center" />
      <Switch
        label="Inspect WebSocket messages"
        description={WEBSOCKET_INSPECTION_HELP}
        checked={config.websocket_inspection === "true"}
        onChange={(e) => updateConfig("websocket_inspection", e.currentTarget.checked ? "true" : "false")}
      />
      {config.websocket_inspection === "true" && (
        <>
          <NumberInput
            label="WebSocket Message Limit"
            description={WEBSOCKET_LIMIT_HELP}
            value={parseInt(config.websocket_message_limit) || 0}
            onChange={(val) => updateConfig("websocket_message_limit", (val ?? 0).toString())}
            min={0}
          />
          {auditOnly && (
            <Alert color="yellow" variant="light">
              {WEBSOCKET_AUDIT_ONLY_NOTE}
            </Alert>
          )}
        </>
      )}

      <Divider label="Tuning" labelPosition="center" />
      <NumberInput
        label="Sample Requests for Tuning"
        description={CORPUS_SAMPLE_HELP}
        placeholder="Off"
        value={parseInt(config.corpus_sample_rate) || ""}
        onChange={(val) => updateConfig("corpus_sample_rate", (Number(val) || 0).toString())}
        min={0}
        allowDecimal={false}
      />

      <Divider label="Second Opinion" labelPosition="center" />
      <AdvisoryReviewFields config={config} updateConfig={updateConfig} />

      <Divider label="Body Limits" labelPosition="center" />
      <Group grow>
        <NumberInput
          label="Request Body Limit"
          description="Max request body size in bytes. 0 = unlimited."
          value={parseInt(config.request_body_limit) || 0}
          onChange={(val) => updateConfig("request_body_limit", (val ?? 0).toString())}
          min={0}
        />
        <NumberInput
          label="Response Body Limit"
          description="Max response body size in bytes. 0 = unlimited."
          value={parseInt(config.response_body_limit) || 0}
          onChange={(val) => updateConfig("response_body_limit", (val ?? 0).toString())}
          min={0}
        />
      </Group>

      <Divider label="API Description" labelPosition="center" />
      <OpenApiSpecFields config={config} updateConfig={updateConfig} auditOnly={auditOnly} />

      <Divider label="Audit Logging" labelPosition="center" />
      <Stack gap="xs">
        <TextInput
          label="Audit Log File (optional)"
          description="Leave blank to use <route>_audit.log. To choose another file, give a name such as myroute.log or team/myroute.log; it is always created under <data-dir>/audit/waf/. Paths elsewhere are refused; only an administrator can choose one, in the global WAF settings."
          placeholder="Auto: <data-dir>/audit/waf/<route>_audit.log"
          value={config.audit_log_path || ""}
          onChange={(e) => updateConfig("audit_log_path", e.currentTarget.value)}
        />
        <Text size="xs" c="dimmed">
          {config.audit_log_path
            ? `Gateon will create this file under <data-dir>/audit/waf/, and its folder, if they don't exist.`
            : `Default location: the Gateon data directory under audit/waf/. The folder and log file are created for you on save.`}
        </Text>
        {/*
          Unset reads as on, as the route WAF itself reads it (ADR 0112): only
          "false" logs every request. Showing unset as off had the switch say the
          opposite of what the WAF did.
        */}
        <Switch
          label="Relevant Only"
          description="Only log requests that matched a rule or were blocked. Off writes a line for every request this route's WAF inspects."
          checked={config.audit_log_relevant_only !== "false"}
          onChange={(e) => updateConfig("audit_log_relevant_only", e.currentTarget.checked ? "true" : "false")}
        />
      </Stack>

      <Divider label="Advanced" labelPosition="center" />
      {/*
        No "Trust Cloudflare Headers" here: the client address is resolved once,
        from the global setting only an administrator may change, and a route
        WAF value that disagrees is refused (ADR 0044, 0046).
      */}
      <Switch
        label="Audit Only"
        description={AUDIT_ONLY_HELP}
        checked={auditOnly}
        onChange={(e) =>
          updateConfig("audit_only", e.currentTarget.checked ? "true" : "false")
        }
      />
    </Stack>
  );
}

export function TurnstileConfigEditor({ config, updateConfig }: EditorProps) {
  const splitTags = (val: string) => (val || "").split(",").map((s) => s.trim()).filter(Boolean);
  const joinTags = (tags: string[]) => tags.join(", ");

  return (
    <Stack gap="md">
      <StoredSecretInput
        label="Secret Key"
        description="Cloudflare Turnstile secret. Or set GATEON_TURNSTILE_SECRET env"
        placeholder="0x4AAAAAAA..."
        value={config.secret || ""}
        onChange={(v) => updateConfig("secret", v)}
      />
      <TextInput
        label="Token Header"
        description="Header containing the token. Default: CF-Turnstile-Response"
        placeholder="CF-Turnstile-Response"
        value={config.header || ""}
        onChange={(e) => updateConfig("header", e.currentTarget.value)}
      />
      <TagsInput
        label="Methods to Verify"
        description="HTTP methods to verify. Select or type and press Enter."
        placeholder="POST, PUT, PATCH, DELETE"
        data={["POST", "PUT", "PATCH", "DELETE", "GET"]}
        value={splitTags(config.methods)}
        onChange={(val) => updateConfig("methods", joinTags(val))}
        clearable
      />
    </Stack>
  );
}

export function BotManagementConfigEditor({ config, updateConfig }: EditorProps) {
  const isEnabled = (key: string) => config[key] === "true";
  const toggle = (key: string, val: boolean) => updateConfig(key, val ? "true" : "false");

  return (
    <Stack gap="md">
      <Switch
        label="Browser Header Check"
        description={BROWSER_HEADER_CHECK_HELP}
        checked={isEnabled("enable_browser_integrity")}
        onChange={(e) => toggle("enable_browser_integrity", e.currentTarget.checked)}
      />
      <Switch
        label="JavaScript Challenge"
        description={JS_CHALLENGE_HELP}
        checked={isEnabled("enable_js_challenge")}
        onChange={(e) => toggle("enable_js_challenge", e.currentTarget.checked)}
      />
      <Select
        label="AI Crawlers and Agents"
        description={AI_AGENTS_HELP}
        data={AI_AGENT_POLICY_OPTIONS}
        value={config.ai_agents || "off"}
        onChange={(val) => updateConfig("ai_agents", !val || val === "off" ? "" : val)}
        allowDeselect={false}
      />
      <NumberInput
        label="Challenge Timeout"
        description="How long a passed challenge admits the same address and browser (seconds). Default: 3600"
        value={parseInt(config.challenge_timeout) || 3600}
        onChange={(val) => updateConfig("challenge_timeout", (val ?? 3600).toString())}
        min={60}
      />
      <StoredSecretInput
        label="Secret Key"
        description="Secret used for signing challenge tokens. Empty uses the global one."
        placeholder="gateon-default-secret"
        value={config.secret_key || ""}
        onChange={(v) => updateConfig("secret_key", v)}
        clearable
      />
    </Stack>
  );
}

export function SchemaValidationConfigEditor({ config, updateConfig }: EditorProps) {
  return (
    <Stack gap="md">
      <Textarea
        label="JSON Schema"
        description="JSON Schema to validate request bodies against"
        placeholder='{ "type": "object", "properties": { "id": { "type": "integer" } } }'
        value={config.schema || ""}
        onChange={(e) => updateConfig("schema", e.currentTarget.value)}
        minRows={10}
        autosize
        styles={{ input: { fontFamily: "monospace" } }}
      />
      <NumberInput
        label="Max body size (bytes)"
        description="Longer bodies are refused with 413 before they are decoded. Leave empty for the resource profile's default (1 MiB; 4 MiB on enterprise)."
        placeholder="1048576"
        min={1}
        allowDecimal={false}
        value={config.max_body_bytes ? Number(config.max_body_bytes) : ""}
        onChange={(val) => updateConfig("max_body_bytes", val === "" ? "" : String(val))}
      />
    </Stack>
  );
}

export function HoneypotConfigEditor({ config, updateConfig }: EditorProps) {
  const splitTags = (val: string) => (val || "").split(",").map((s) => s.trim()).filter(Boolean);
  const joinTags = (tags: string[]) => tags.join(", ");

  return (
    <Stack gap="md">
      <TagsInput
        label="Trap Paths"
        description="Requests to these paths will immediately block the source IP"
        placeholder="/.env, /wp-admin.php, /config.php"
        value={splitTags(config.paths)}
        onChange={(val) => updateConfig("paths", joinTags(val))}
        clearable
      />
    </Stack>
  );
}

export function RequestIDConfigEditor() {
  return (
    <Text size="sm" c="dimmed">
      Automatically generates and injects a unique X-Request-ID header for each request. No configuration required.
    </Text>
  );
}

export function GeoIPConfigEditor({ config, updateConfig }: EditorProps) {
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadSuccess, setUploadSuccess] = useState<string | null>(null);

  const splitTags = (val: string) => (val || "").split(",").map((s) => s.trim()).filter(Boolean);
  const joinTags = (tags: string[]) => tags.join(", ");

  const handleUpload = async (file: File | null) => {
    if (!file) return;

    setUploading(true);
    setUploadError(null);
    setUploadSuccess(null);

    const formData = new FormData();
    formData.append("file", file);

    try {
      const res = await apiFetch("/v1/geoip/upload", {
        method: "POST",
        body: formData,
      });
      if (!res.ok) {
        throw new Error(await res.text());
      }
      const data = (await res.json()) as { path?: string };
      if (!data.path) {
        throw new Error("upload response missing path");
      }

      updateConfig("db_path", data.path);
      setUploadSuccess(`Uploaded successfully: ${data.path}`);
    } catch (err: any) {
      setUploadError(err?.message || "Upload failed");
    } finally {
      setUploading(false);
    }
  };

  return (
    <Stack gap="md">
      <TextInput
        label="GeoIP Database Path"
        description="Path to GeoLite2-Country.mmdb. Or set GATEON_GEOIP_DB_PATH env"
        placeholder="/etc/gateon/GeoLite2-Country.mmdb"
        value={config.db_path || ""}
        onChange={(e) => updateConfig("db_path", e.currentTarget.value)}
      />
      <Group gap="xs" align="end">
        <FileButton accept=".mmdb" onChange={handleUpload}>
          {(props) => (
            <Button {...props} loading={uploading} variant="light">
              Upload GeoLite DB
            </Button>
          )}
        </FileButton>
      </Group>
      <Text size="xs" c="dimmed">
        Select a `.mmdb` file to upload it and auto-fill the database path.
      </Text>
      {uploadError && (
        <Text size="sm" c="red">
          {uploadError}
        </Text>
      )}
      {uploadSuccess && (
        <Text size="sm" c="green">
          {uploadSuccess}
        </Text>
      )}
      <TagsInput
        label="Allow Countries"
        description="ISO 3166-1 alpha-2 codes (e.g. US, GB, DE). Empty = allow all except deny list."
        placeholder="US, GB, DE, FR"
        value={splitTags(config.allow_countries)}
        onChange={(val) => updateConfig("allow_countries", joinTags(val))}
        styles={{ input: { minHeight: 60 } }}
        clearable
      />
      <TagsInput
        label="Deny Countries"
        description="ISO codes to always block. Takes precedence over allow list."
        placeholder="CN, RU"
        value={splitTags(config.deny_countries)}
        onChange={(val) => updateConfig("deny_countries", joinTags(val))}
        styles={{ input: { minHeight: 60 } }}
        clearable
      />
      <ClientAddressNote />
    </Stack>
  );
}

export function HMACConfigEditor({ config, updateConfig }: EditorProps) {
  const splitTags = (val: string) => (val || "").split(",").map((s) => s.trim()).filter(Boolean);
  const joinTags = (tags: string[]) => tags.join(", ");

  return (
    <Stack gap="md">
      <StoredSecretInput
        label="Secret"
        description="HMAC secret for signature verification. Or GATEON_HMAC_SECRET env"
        placeholder="webhook-secret"
        value={config.secret || ""}
        onChange={(v) => updateConfig("secret", v)}
      />
      <TextInput
        label="Signature Header"
        description="Header containing the HMAC. Default: X-Signature-256"
        placeholder="X-Signature-256"
        value={config.header || ""}
        onChange={(e) => updateConfig("header", e.currentTarget.value)}
      />
      <TextInput
        label="Signature Prefix"
        description="Prefix to strip from header value (e.g. sha256= for GitHub)"
        placeholder="sha256="
        value={config.prefix || ""}
        onChange={(e) => updateConfig("prefix", e.currentTarget.value)}
      />
      <TagsInput
        label="Methods to Verify"
        description="HTTP methods to verify. Empty = verify all."
        placeholder="POST, PUT"
        data={["POST", "PUT", "PATCH", "DELETE", "GET"]}
        value={splitTags(config.methods)}
        onChange={(val) => updateConfig("methods", joinTags(val))}
        clearable
      />
      <NumberInput
        label="Body Limit (bytes)"
        description="Max body size to read for HMAC. Default: 1MB"
        value={parseInt(config.body_limit) || 1048576}
        onChange={(val) =>
          updateConfig("body_limit", (val ?? 1048576).toString())
        }
        min={1024}
      />
    </Stack>
  );
}

export function XFCCConfigEditor({ config, updateConfig }: EditorProps) {
  return (
    <Stack gap="md">
      <Text size="sm">Extract and forward client certificate details to backend services via X-Forwarded-Client-Cert header.</Text>
      <Switch
        label="Forward By"
        description="Name this gateway in By=, Envoy's URI SAN of the proxy's own certificate."
        checked={config.forward_by === "true"}
        onChange={(e) => updateConfig("forward_by", e.currentTarget.checked ? "true" : "false")}
      />
      {config.forward_by === "true" && (
        <TextInput
          label="By (this gateway's URI)"
          description="The URI this gateway forwards as By=, usually the URI SAN of its certificate."
          placeholder="spiffe://example.org/gateway"
          required
          value={config.by || ""}
          error={xfccProblem(config)}
          onChange={(e) => updateConfig("by", e.currentTarget.value)}
        />
      )}
      <Switch
        label="Forward Hash"
        checked={config.forward_hash === "true"}
        onChange={(e) => updateConfig("forward_hash", e.currentTarget.checked ? "true" : "false")}
      />
      <Switch
        label="Forward Subject"
        checked={config.forward_subject === "true"}
        onChange={(e) => updateConfig("forward_subject", e.currentTarget.checked ? "true" : "false")}
      />
      <Switch
        label="Forward URI"
        checked={config.forward_uri === "true"}
        onChange={(e) => updateConfig("forward_uri", e.currentTarget.checked ? "true" : "false")}
      />
      <Switch
        label="Forward DNS"
        checked={config.forward_dns === "true"}
        onChange={(e) => updateConfig("forward_dns", e.currentTarget.checked ? "true" : "false")}
      />
    </Stack>
  );
}

export function TLSBindingConfigEditor({ config, updateConfig }: EditorProps) {
  return (
    <Stack gap="md">
      <Text size="sm">
        Binds the backend's session cookie to the client certificate of the TLS connection it was issued on. The
        session is then refused from any other certificate, from a connection without one, and over plain HTTP.
        Needs a TLS entrypoint that asks clients for a certificate; saving it on a route served without TLS is
        refused.
      </Text>
      <TextInput
        label="Session Cookie Name"
        description="The cookie your backend sets for a signed-in session."
        placeholder="session"
        value={config.cookie_name || ""}
        onChange={(e) => updateConfig("cookie_name", e.currentTarget.value)}
      />
      <StoredSecretInput
        label="Binding Secret"
        description="32+ characters, the same on every gateway serving the route. Changing it ends every bound session."
        required
        value={config.secret || ""}
        error={tlsBindingProblem(config)}
        onChange={(v) => updateConfig("secret", v)}
      />
    </Stack>
  );
}

export function IPFilterConfigEditor({ config, updateConfig }: EditorProps) {
  const [importing, setImporting] = useState(false);

  const splitTags = (val: string) => (val || "").split(",").map((s) => s.trim()).filter(Boolean);
  const joinTags = (tags: string[]) => tags.join(", ");

  const handleImportCloudflare = async () => {
    setImporting(true);
    try {
      const ips = await getCloudflareIPs();
      const newIps = [...ips.ipv4Cidrs, ...ips.ipv6Cidrs];
      const current = config.allow_list
        ? config.allow_list.split(",").map((s) => s.trim())
        : [];
      const merged = Array.from(new Set([...current, ...newIps]))
        .filter(Boolean)
        .join(", ");
      updateConfig("allow_list", merged);
    } catch (err) {
      console.error("Failed to import Cloudflare IPs:", err);
    } finally {
      setImporting(false);
    }
  };

  return (
    <Stack gap="md">
      <TagsInput
        label="Allow List"
        description="IPs or CIDRs to allow. If set, only these are allowed."
        placeholder="10.0.0.0/8, 192.168.1.1"
        value={splitTags(config.allow_list)}
        onChange={(val) => updateConfig("allow_list", joinTags(val))}
        error={ipListError(splitTags(config.allow_list))}
        styles={{ input: { minHeight: 60 } }}
        clearable
      />
      <Group>
        <Button
          variant="light"
          size="xs"
          loading={importing}
          onClick={handleImportCloudflare}
        >
          Import Cloudflare IPs
        </Button>
      </Group>
      <TagsInput
        label="Deny List"
        description="IPs or CIDRs to always block."
        placeholder="10.0.0.100, 192.168.0.0/24"
        value={splitTags(config.deny_list)}
        onChange={(val) => updateConfig("deny_list", joinTags(val))}
        error={ipListError(splitTags(config.deny_list))}
        styles={{ input: { minHeight: 60 } }}
        clearable
      />
      <ClientAddressNote />
    </Stack>
  );
}

export function PolicyConfigEditor({ config, onChange }: { config: Record<string, string>; onChange: (config: Record<string, string>) => void }) {
  const rules = Object.entries(config || {})
    .filter(([k]) => k.startsWith("rule_"))
    .map(([k, v]) => ({
      name: k.replace("rule_", ""),
      expression: v,
      message: config[`message_${k.replace("rule_", "")}`] || "",
    }));

  const updateConfig = (key: string, value: string) => {
    onChange({ ...config, [key]: value });
  };

  const addRule = () => {
    const id = Date.now();
    onChange({
      ...config,
      // The list above and internal/middleware/policy_factory.go both select
      // rules by the "rule_" prefix; a key that only starts with "rule" is
      // invisible to both.
      [`rule_new_rule_${id}`]: "true",
      [`message_new_rule_${id}`]: "",
    });
  };

  const removeRule = (name: string) => {
    const newConfig = { ...config };
    delete newConfig[`rule_${name}`];
    delete newConfig[`message_${name}`];
    onChange(newConfig);
  };

  return (
    <Stack gap="md">
      <Text size="sm">
        Each rule is a CEL expression that must be true for the request to pass. Variables:
        `request.method`, `request.path`, `request.host`, `request.query` and `request.header`
        (maps of lists), and `auth`, which is the verified caller's claims themselves — `auth.sub`,
        `auth.role` — and is empty unless an auth middleware runs before this one. Reading a key
        that is not there is an error, which refuses the request: guard it with `has(auth.role)`.
      </Text>
      {rules.map((rule, index) => (
        <Stack key={index} gap="xs" style={{ border: '1px solid var(--mantine-color-gray-2)', padding: '12px', borderRadius: '8px' }}>
          <Group justify="space-between" align="flex-end">
            <TextInput
              label="Rule Name"
              placeholder="e.g. adminOnly"
              value={rule.name}
              onChange={(e) => {
                const newName = e.currentTarget.value;
                if (!newName || newName === rule.name) return;
                const newConfig = { ...config };
                delete newConfig[`rule_${rule.name}`];
                delete newConfig[`message_${rule.name}`];
                newConfig[`rule_${newName}`] = rule.expression;
                newConfig[`message_${newName}`] = rule.message;
                onChange(newConfig);
              }}
              style={{ flex: 1 }}
            />
            <ActionIcon color="red" variant="light" onClick={() => removeRule(rule.name)} mb="xs">
              <IconTrash size={16} />
            </ActionIcon>
          </Group>
          <TextInput
            label="CEL Expression"
            placeholder="auth.role == 'admin'"
            value={rule.expression}
            onChange={(e) => updateConfig(`rule_${rule.name}`, e.currentTarget.value)}
          />
          <TextInput
            label="Error Message (optional)"
            placeholder="Access denied: Admin role required"
            value={rule.message}
            onChange={(e) => updateConfig(`message_${rule.name}`, e.currentTarget.value)}
          />
        </Stack>
      ))}
      <Button variant="light" leftSection={<IconPlus size={14} />} onClick={addRule} style={{ alignSelf: 'flex-start' }}>
        Add Rule
      </Button>
    </Stack>
  );
}

export function FileSecurityConfigEditor({ config, updateConfig }: EditorProps) {
  const isEnabled = (key: string) => config[key] === "true";
  const toggle = (key: string, val: boolean) => updateConfig(key, val ? "true" : "false");
  const splitTags = (val: string) => (val || "").split(",").map((s) => s.trim()).filter(Boolean);
  const joinTags = (tags: string[]) => tags.join(", ");

  return (
    <Stack gap="md">
      <Switch
        label="Enable ClamAV Scanning"
        description="Stream file uploads to ClamAV for virus detection"
        checked={isEnabled("enable_clamav")}
        onChange={(e) => toggle("enable_clamav", e.currentTarget.checked)}
      />
      {isEnabled("enable_clamav") && (
        <TextInput
          label="ClamAV Address"
          description="TCP or Unix socket address (e.g. tcp://localhost:3310)"
          placeholder="tcp://localhost:3310"
          value={config.clamav_addr || ""}
          onChange={(e) => updateConfig("clamav_addr", e.currentTarget.value)}
        />
      )}
      <Divider label="MIME Validation" labelPosition="center" />
      <TagsInput
        label="Allowed MIME Types"
        description="Only allow these MIME types. If set, others are blocked."
        placeholder="image/jpeg, image/png, application/pdf"
        value={splitTags(config.allowed_mime_types)}
        onChange={(val) => updateConfig("allowed_mime_types", joinTags(val))}
        clearable
      />
      <TagsInput
        label="Blocked MIME Types"
        description="Always block these MIME types."
        placeholder="application/x-msdownload, application/x-sh"
        value={splitTags(config.blocked_mime_types)}
        onChange={(val) => updateConfig("blocked_mime_types", joinTags(val))}
        clearable
      />
      <NumberInput
        label="Max File Size (bytes)"
        description="Maximum allowed size for individual files. 0 = unlimited."
        value={parseInt(config.max_file_size) || 0}
        onChange={(val) => updateConfig("max_file_size", (val ?? 0).toString())}
        min={0}
      />
      <Text size="xs" c="dimmed">
        Every upload is checked for an extension that disagrees with its magic
        number, and for executable content hidden inside a benign file type. Both
        checks are always on and cannot be turned off.
      </Text>
    </Stack>
  );
}

export function OIDCConfigEditor({ config, updateConfig }: EditorProps) {
  const splitTags = (val: string) => (val || "").split(",").map((s) => s.trim()).filter(Boolean);
  const joinTags = (tags: string[]) => tags.join(", ");

  return (
    <Stack gap="md">
      <TextInput
        label="Issuer URL"
        description="OIDC Provider discovery URL (e.g. https://accounts.google.com)"
        placeholder="https://..."
        value={config.issuer || ""}
        onChange={(e) => updateConfig("issuer", e.currentTarget.value)}
        required
      />
      <Group grow>
        <TextInput
          label="Client ID"
          placeholder="your-client-id"
          value={config.client_id || ""}
          onChange={(e) => updateConfig("client_id", e.currentTarget.value)}
          required
        />
        <StoredSecretInput
          label="Client Secret"
          description="Kept only while the issuer stays the same."
          placeholder="your-client-secret"
          value={config.client_secret || ""}
          onChange={(v) => updateConfig("client_secret", v)}
        />
      </Group>
      <TextInput
        label="Redirect URL"
        description="Callback URL (e.g. https://your-gateon/auth/callback)"
        placeholder="https://..."
        value={config.redirect_url || ""}
        onChange={(e) => updateConfig("redirect_url", e.currentTarget.value)}
        required
      />
      <TagsInput
        label="Scopes"
        description="OIDC Scopes to request"
        placeholder="openid, profile, email"
        value={splitTags(config.scopes)}
        onChange={(val) => updateConfig("scopes", joinTags(val))}
        clearable
      />
    </Stack>
  );
}

export function SecurityHeadersConfigEditor({ config, updateConfig }: EditorProps) {
  return (
    <Stack gap="md">
      <Select
        label="Security Headers Preset"
        description="Legacy: nosniff, same-origin framing and a referrer policy, with no CSP. Recommended adds a same-origin CSP, a permissions policy and, over HTTPS, one year of HSTS. Strict denies framing, sends no referrer and preloads two years of HSTS. None leaves the backend's headers alone."
        placeholder="Select preset"
        data={[
          { value: "legacy", label: "Legacy (default)" },
          { value: "recommended", label: "Recommended" },
          { value: "strict", label: "Strict (Maximum Security)" },
          { value: "none", label: "None" },
        ]}
        value={config.preset || "legacy"}
        onChange={(val) => updateConfig("preset", val || "legacy")}
        allowDeselect={false}
      />
    </Stack>
  );
}
