// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Box, Button, Code, Group, Image, Paper, PasswordInput, SimpleGrid, Stack, Text, TextInput, Title, rem } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useNavigate } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { IconAlertCircle } from "@tabler/icons-react";
import { COPYRIGHT_HOLDER, COPYRIGHT_YEAR } from "../copyright";
import classes from "./LoginPage.module.css";
import { COOKIE_SESSION, useAuthStore } from "../store/useAuthStore";
import { getApiBaseUrl } from "../store/useApiConfigStore";
import type { Enroll2FAResponse } from "../services/gen/gateon/v1/auth_pb";
import {
  enrolmentRefusalMessage,
  isChallengeRefusal,
  SIGN_IN_EXPIRED,
  signInCodeRefusalMessage,
  signInRefusalMessage,
} from "../components/signInMessages";

export default function LoginPage() {
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [step, setStep] = useState<"login" | "2fa" | "2fa-setup">("login");
  const [tempUser, setTempUser] = useState<any>(null);
  // The generated message, which the server writes with protojson: both ends
  // take these names from auth.proto. Restated here by hand they drifted, and
  // the page read qrCodeUrl and recoveryCodes that never arrived.
  const [enrollData, setEnrollData] = useState<Omit<Enroll2FAResponse, "$typeName" | "$unknown"> | null>(null);
  const [tfaCode, setTfaCode] = useState("");
  // The password step's proof, which the code step must carry (ADR 0039).
  // Component state only -- never the auth store and never web storage: it
  // is a credential for the next five minutes.
  const [challenge, setChallenge] = useState("");
  const tfaInputRef = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const setAuth = useAuthStore((state) => state.setAuth);

  // Move focus to the verification code field when the 2FA step appears so
  // keyboard and screen-reader users land on the only relevant input. This is
  // an explicit, expected context change (preferred over the `autoFocus` prop).
  useEffect(() => {
    if (step === "2fa" || step === "2fa-setup") {
      tfaInputRef.current?.focus();
    }
  }, [step]);

  const form = useForm({
    initialValues: {
      username: "",
      password: "",
    },
    validate: {
      username: (value) => (value.length < 1 ? "Username is required" : null),
      password: (value) => (value.length < 1 ? "Password is required" : null),
    },
  });

  const handleSubmit = async (values: typeof form.values) => {
    setLoading(true);
    setError(null);

    try {
      const res = await fetch(`${getApiBaseUrl()}/v1/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(values),
        credentials: "include", // allow session cookie to be set
      });

      if (res.ok) {
        const data = await res.json();
        if (data.twoFactorRequired) {
          setTempUser(data.user);
          setChallenge(data.twoFactorChallenge ?? "");
          setStep("2fa");
        } else if (data.twoFactorSetupRequired) {
          setChallenge(data.twoFactorChallenge ?? "");
          // The account has no second factor yet, and every account must
          // have one (ADR 0088). Begin first-time enrolment (re-uses the
          // just-entered password); the session comes from the first code.
          await startEnrollment(values.username, values.password);
        } else {
          // The server has already set the HttpOnly gateon_session cookie.
          // Deliberately not storing data.token: keeping the bearer token in
          // reachable client state is what made a single XSS bug in this
          // dashboard equivalent to full administrator compromise.
          setAuth(COOKIE_SESSION, data.user);
          navigate({ to: "/" });
        }
      } else {
        setError(signInRefusalMessage(res.status));
      }
    } catch (err) {
      setError(
        "Failed to connect to Gateon API. Please check if the gateway is running.",
      );
    } finally {
      setLoading(false);
    }
  };

  const handle2FAVerify = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`${getApiBaseUrl()}/v1/auth/2fa/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: tempUser.id, code: tfaCode, challenge }),
        credentials: "include",
      });

      if (res.ok) {
        const data = await res.json();
        if (data.success) {
          // The server has already set the HttpOnly gateon_session cookie.
          // Deliberately not storing data.token: keeping the bearer token in
          // reachable client state is what made a single XSS bug in this
          // dashboard equivalent to full administrator compromise.
          setChallenge("");
          setAuth(COOKIE_SESSION, data.user);
          navigate({ to: "/" });
        } else {
          setError(signInCodeRefusalMessage(401));
        }
      } else if (await isChallengeRefusal(res)) {
        // The password step is no longer proven: back to it.
        restartSignIn();
        setError(SIGN_IN_EXPIRED);
      } else {
        setError(signInCodeRefusalMessage(res.status));
      }
    } catch (err) {
      setError("The gateway could not be reached. Check your connection and try again.");
    } finally {
      setLoading(false);
    }
  };

  const restartSignIn = () => {
    setChallenge("");
    setTfaCode("");
    setEnrollData(null);
    setTempUser(null);
    setStep("login");
  };

  const startEnrollment = async (username: string, password: string) => {
    setError(null);
    try {
      const res = await fetch(`${getApiBaseUrl()}/v1/auth/2fa/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
        credentials: "include",
      });
      if (res.ok) {
        const data = await res.json();
        setEnrollData(data);
        setTempUser({ id: data.id });
        setTfaCode("");
        setStep("2fa-setup");
      } else {
        setError(enrolmentRefusalMessage(res.status));
      }
    } catch (err) {
      setError("The gateway could not be reached. Check your connection and try again.");
    }
  };

  const heading =
    step === "login" ? "Sign in to Gateon" : step === "2fa-setup" ? "Set up two-factor sign-in" : "Enter your code";
  const subheading =
    step === "login"
      ? "Use your Gateon account."
      : step === "2fa-setup"
        ? "Every Gateon account signs in with an authenticator app. Set one up to continue."
        : "Open your authenticator app and enter the 6-digit code for Gateon.";

  // Enter in the code field submits, as it does on the password step.
  const submitCode = (e: React.FormEvent) => {
    e.preventDefault();
    void handle2FAVerify();
  };

  const codeInput = (
    <TextInput
      label="Verification code"
      placeholder="000 000"
      required
      size="md"
      inputMode="numeric"
      autoComplete="one-time-code"
      value={tfaCode}
      onChange={(e) => setTfaCode(e.currentTarget.value)}
      ref={tfaInputRef}
      styles={{ input: { textAlign: "center", fontSize: rem(20), letterSpacing: rem(6), fontFamily: "var(--mantine-font-family-monospace)" } }}
    />
  );

  return (
    <Box className={classes.page}>
      <Stack className={classes.column} gap="lg">
        <Group gap={10} justify="center">
          <Image src="/gateon-logo.svg" alt="" w={28} h={28} />
          <Text fw={600} size="lg">
            Gateon
          </Text>
        </Group>

        <Paper className={classes.card} withBorder radius="lg" p={32}>
          <Stack gap={4} mb="xl">
            <Title order={1} fz={20} fw={600}>
              {heading}
            </Title>
            <Text size="sm" c="dimmed">
              {subheading}
            </Text>
          </Stack>

          {error && (
            <Alert icon={<IconAlertCircle size="1.1rem" />} color="red" variant="light" mb="lg">
              {error}
            </Alert>
          )}

          {step === "login" ? (
            <form onSubmit={form.onSubmit(handleSubmit)}>
              <Stack gap="md">
                <TextInput
                  label="Username"
                  required
                  size="md"
                  autoComplete="username"
                  {...form.getInputProps("username")}
                />
                <PasswordInput
                  label="Password"
                  required
                  size="md"
                  autoComplete="current-password"
                  {...form.getInputProps("password")}
                />
                <Button fullWidth type="submit" loading={loading} size="md" mt="xs">
                  Sign in
                </Button>
              </Stack>
            </form>
          ) : step === "2fa-setup" ? (
            <Stack gap="md" component="form" onSubmit={submitCode}>
              {enrollData && (
                <>
                  <Text size="sm" fw={500}>
                    1. Scan this code with your authenticator app
                  </Text>
                  <Image src={enrollData.qrCodeUrl} maw={168} mx="auto" fit="contain" alt="QR code for your authenticator app" />
                  <Text size="xs" c="dimmed" ta="center">
                    Or enter this key by hand: <Code>{enrollData.secret}</Code>
                  </Text>
                  {enrollData.recoveryCodes?.length > 0 && (
                    <>
                      <Text size="sm" fw={500}>
                        2. Save your recovery codes
                      </Text>
                      <Text size="xs" c="dimmed">
                        Keep them somewhere safe. If you lose your device, they are the only way back into your account.
                      </Text>
                      <SimpleGrid cols={2} spacing="xs">
                        {enrollData.recoveryCodes.map((c) => (
                          <Code key={c} block ta="center">
                            {c}
                          </Code>
                        ))}
                      </SimpleGrid>
                    </>
                  )}
                  <Text size="sm" fw={500}>
                    {enrollData.recoveryCodes?.length > 0 ? "3" : "2"}. Enter the 6-digit code to finish
                  </Text>
                </>
              )}
              {codeInput}
              <Button fullWidth type="submit" loading={loading} size="md">
                Verify and turn on
              </Button>
              <Button variant="subtle" color="gray" fullWidth onClick={restartSignIn}>
                Back to sign in
              </Button>
            </Stack>
          ) : (
            <Stack gap="md" component="form" onSubmit={submitCode}>
              {codeInput}
              <Button fullWidth type="submit" loading={loading} size="md">
                Verify and sign in
              </Button>
              <Button variant="subtle" color="gray" fullWidth onClick={restartSignIn}>
                Back to sign in
              </Button>
            </Stack>
          )}
        </Paper>

        <Text size="xs" c="dimmed" ta="center">
          © {COPYRIGHT_YEAR} {COPYRIGHT_HOLDER}. All rights reserved.
        </Text>
      </Stack>
    </Box>
  );
}
