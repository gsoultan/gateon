// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useState } from "react";
import {
  Avatar,
  Badge,
  Box,
  Button,
  Card,
  Divider,
  Grid,
  Group,
  Paper,
  Stack,
  Text,
  ThemeIcon,
  Title,
  Tooltip,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { useNavigate } from "@tanstack/react-router";
import {
  IconCheck,
  IconKey,
  IconLogout,
  IconShieldCheck,
  IconShieldOff,
  IconUser,
  IconUserCircle,
} from "@tabler/icons-react";
import { useSignOut } from "../hooks/useSignOut";
import { useAuthStore } from "../store/useAuthStore";
import { queryClient } from "../queryClient";
import { TwoFactorModal } from "../components/TwoFactorModal";
import { ChangePasswordForm } from "../components/ChangePasswordForm";
import { SIGN_OUT_SCOPE } from "../components/signOut";

const ROLE_COLOR: Record<string, string> = {
  admin: "red",
  operator: "blue",
  viewer: "gray",
};

const ROLE_DESCRIPTION: Record<string, string> = {
  admin: "Full access: manage users, global config, and all resources.",
  operator: "Read & write access to routes, services, and configuration.",
  viewer: "Read-only access to dashboards and resources.",
};

export default function ProfilePage() {
  const user = useAuthStore((s) => s.user);
  const logout = useAuthStore((s) => s.logout);
  const setAuth = useAuthStore((s) => s.setAuth);
  const token = useAuthStore((s) => s.token);
  const navigate = useNavigate();

  const [tfaOpened, { open: tfaOpen, close: tfaClose }] = useDisclosure(false);
  const [signingOut, setSigningOut] = useState(false);
  const signOut = useSignOut();

  // Changing the password ends every session the account has, this one
  // included (the session is bound to the password), so say so and go to the
  // sign-in page instead of letting the next request fail.
  const handlePasswordChanged = () => {
    notifications.show({
      title: "Password changed",
      message: "Sign in again with your new password.",
      color: "green",
      icon: <IconCheck size={16} />,
    });
    queryClient.clear();
    logout();
    void navigate({ to: "/login" });
  };

  const handle2FASuccess = () => {
    const replaced = !!user?.twoFactorEnabled;
    if (user) {
      setAuth(token ?? "__cookie__", { ...user, twoFactorEnabled: true });
    }
    notifications.show({
      title: replaced ? "Authenticator replaced" : "Two-factor authentication enabled",
      message: replaced
        ? "Sign in with codes from your new authenticator. Your old one and its recovery codes no longer work."
        : "Your account is now protected with 2FA.",
      color: "green",
      icon: <IconShieldCheck size={16} />,
    });
  };

  const handleSignOut = async () => {
    setSigningOut(true);
    // Still signed in: stop the spinner so the button can be pressed again.
    if (!(await signOut())) setSigningOut(false);
  };

  const username = user?.username ?? "Account";
  const role = user?.role ?? "viewer";
  const initial = user?.username?.charAt(0)?.toUpperCase();
  const twoFactorEnabled = !!user?.twoFactorEnabled;

  return (
    <Stack gap="lg">
      <Group gap="sm" wrap="wrap">
        <ThemeIcon size={36} radius="md" variant="light" color="gray">
          <IconUserCircle size={22} />
        </ThemeIcon>
        <Box>
          <Title order={2} style={{ letterSpacing: "-0.02em" }}>
            Profile
          </Title>
          <Text size="sm" c="dimmed">
            Manage your account details and security settings.
          </Text>
        </Box>
      </Group>

      <Card withBorder radius="lg" shadow="sm" p="xl">
        <Group justify="space-between" wrap="wrap" gap="lg">
          <Group gap="lg" wrap="wrap">
            <Avatar color="brand" radius="xl" size={72}>
              {initial || <IconUser size={36} />}
            </Avatar>
            <Stack gap={4} style={{ flex: 1, minWidth: 200 }}>
              <Title order={3} fw={600}>
                {username}
              </Title>
              <Group gap="xs">
                <Badge color={ROLE_COLOR[role] ?? "gray"} variant="light" size="md">
                  {role}
                </Badge>
                <Badge
                  color={twoFactorEnabled ? "green" : "gray"}
                  variant="light"
                  size="md"
                  leftSection={
                    twoFactorEnabled ? (
                      <IconShieldCheck size={12} />
                    ) : (
                      <IconShieldOff size={12} />
                    )
                  }
                >
                  {twoFactorEnabled ? "2FA on" : "2FA off"}
                </Badge>
              </Group>
              <Text size="xs" c="dimmed" maw={420}>
                {ROLE_DESCRIPTION[role]}
              </Text>
            </Stack>
          </Group>
          <Tooltip label={SIGN_OUT_SCOPE}>
            <Button
              color="red"
              variant="light"
              leftSection={<IconLogout size={16} />}
              onClick={handleSignOut}
              loading={signingOut}
            >
              Sign out
            </Button>
          </Tooltip>
        </Group>
      </Card>

      <Grid gap="lg">
        <Grid.Col span={{ base: 12, md: 6 }}>
          <Card withBorder radius="lg" shadow="sm" p="lg" h="100%">
            <Group gap="sm" mb="md">
              <ThemeIcon size={32} radius="md" variant="light" color="gray">
                <IconKey size={18} />
              </ThemeIcon>
              <Box>
                <Text fw={600}>Change password</Text>
                <Text size="xs" c="dimmed">
                  Use a strong, unique password.
                </Text>
              </Box>
            </Group>
            <Divider mb="md" />
            {user && (
              <ChangePasswordForm
                userId={user.id}
                own
                onChanged={handlePasswordChanged}
                submitLabel="Update password"
              />
            )}
          </Card>
        </Grid.Col>

        <Grid.Col span={{ base: 12, md: 6 }}>
          <Card withBorder radius="lg" shadow="sm" p="lg" h="100%">
            <Group gap="sm" mb="md">
              <ThemeIcon
                size={32}
                radius="md"
                variant="light"
                color={twoFactorEnabled ? "green" : "blue"}
              >
                <IconShieldCheck size={18} />
              </ThemeIcon>
              <Box>
                <Text fw={600}>Two-factor authentication</Text>
                <Text size="xs" c="dimmed">
                  Add an extra layer of security at sign in.
                </Text>
              </Box>
            </Group>
            <Divider mb="md" />
            <Stack gap="md">
              <Paper withBorder radius="md" p="md">
                <Group justify="space-between">
                  <Group gap="sm">
                    <ThemeIcon
                      variant="light"
                      color={twoFactorEnabled ? "green" : "gray"}
                      radius="xl"
                    >
                      {twoFactorEnabled ? (
                        <IconShieldCheck size={16} />
                      ) : (
                        <IconShieldOff size={16} />
                      )}
                    </ThemeIcon>
                    <Text size="sm" fw={600}>
                      {twoFactorEnabled ? "Enabled" : "Not enabled"}
                    </Text>
                  </Group>
                  <Tooltip
                    label={
                      twoFactorEnabled
                        ? "Move your sign-in codes to a new authenticator app"
                        : "Set up an authenticator app"
                    }
                  >
                    <Button
                      variant={twoFactorEnabled ? "default" : "filled"}
                      disabled={!user}
                      onClick={tfaOpen}
                    >
                      {twoFactorEnabled ? "Replace authenticator" : "Enable 2FA"}
                    </Button>
                  </Tooltip>
                </Group>
              </Paper>
              <Text size="xs" c="dimmed">
                Every account signs in with a password and a code from an
                authenticator app. When you replace your authenticator, the
                current one keeps working until you confirm a code from the new
                one.
              </Text>
            </Stack>
          </Card>
        </Grid.Col>
      </Grid>

      {user && (
        <TwoFactorModal
          opened={tfaOpened}
          onClose={tfaClose}
          user={user}
          onSuccess={handle2FASuccess}
        />
      )}
    </Stack>
  );
}
