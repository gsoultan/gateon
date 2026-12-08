// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { createTheme, virtualColor, type MantineColorsTuple } from "@mantine/core";

// The accent: links, focus rings, selected rows and informational states. It
// is used sparingly; a page is neutral until something needs attention.
const brand: MantineColorsTuple = [
  "#edf2fd",
  "#d9e3fb",
  "#b0c6f6",
  "#85a7f1",
  "#6b97f5",
  "#4a7de9",
  "#2d63e2",
  "#1f4fc0",
  "#1a43a3",
  "#153684",
];

// Ink: the primary action, the active tab, a switch that is on. A dashboard
// that renders hostile traffic should look calm, so the strongest colour on a
// page is the text colour, and colour proper is kept for state.
const ink: MantineColorsTuple = [
  "#f3f4f6",
  "#e9eaee",
  "#c9cdd4",
  "#a0a5b1",
  "#6e7380",
  "#4a4f5a",
  "#2e323a",
  "#15171c",
  "#101114",
  "#0b0c0e",
];

// Light neutrals: shade 0 is the canvas behind the page, 1 a quiet fill, 3 the
// one border every card, table and input shares.
const gray: MantineColorsTuple = [
  "#f5f6f8",
  "#f0f1f4",
  "#ebedf0",
  "#e8eaee",
  "#ced2d9",
  "#a3a9b4",
  "#6f7582",
  "#5b6170",
  "#3a3e48",
  "#15171c",
];

// Dark neutrals. 7 is the page panel, 8 the canvas around it, 6 a field or a
// quiet fill, 4 the border. Mantine reads 0 as dark-mode text and 2 as dimmed.
const dark: MantineColorsTuple = [
  "#e9eaee",
  "#c4c7cf",
  "#a0a5b1",
  "#7c818d",
  "#2b2e35",
  "#25282e",
  "#1c1e23",
  "#141619",
  "#0f1013",
  "#0c0d10",
];

// State colours. Shade 6 is what light mode draws text and dots in, shade 4
// what dark mode does, so both are picked for 4.5:1 on their surfaces rather
// than taken from Mantine's defaults (yellow-6 on white is 1.9:1).
const green: MantineColorsTuple = ["#e8f5ee", "#c9ead8", "#9fd8b9", "#73c598", "#5bcb95", "#2f9a66", "#157046", "#11603c", "#0d4f31", "#093e26"];
const yellow: MantineColorsTuple = ["#fcf2e1", "#f8e2bb", "#f2cb85", "#edb75e", "#e8aa4f", "#b8761a", "#8f5400", "#784600", "#613900", "#4a2b00"];
const red: MantineColorsTuple = ["#fcebea", "#f8d3d1", "#f2aaa6", "#f39390", "#f27c77", "#d44b47", "#b92e2b", "#9b2522", "#7e1d1b", "#611514"];

const sansSerif = "Inter, ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif";

/**
 * The dashboard's single source of look and spacing. Pages take their density
 * from here rather than setting padding, radius and input size one component
 * at a time, so a form reads the same on every page.
 */
export const theme = createTheme({
  primaryColor: "ink",
  // Ink is near-black in light mode and near-white in dark mode, so a primary
  // button reads as the strongest thing on the page in both.
  primaryShade: { light: 7, dark: 1 },
  autoContrast: true,
  cursorType: "pointer",
  focusRing: "auto",
  fontFamily: sansSerif,
  fontFamilyMonospace: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
  defaultRadius: "md",
  white: "#fff",
  black: "#15171c",
  colors: {
    brand,
    gray,
    dark,
    green,
    yellow,
    orange: yellow,
    red,
    inkLight: ink,
    inkDark: ink,
    // Virtual, so Mantine resolves the text on an ink button per scheme:
    // white on near-black in light mode, near-black on near-white in dark.
    ink: virtualColor({ name: "ink", light: "inkLight", dark: "inkDark" }),
  },
  // Soft corners: 6 for tags, 9 for controls, 14 for cards, 16 for the page.
  radius: { xs: "4px", sm: "6px", md: "9px", lg: "14px", xl: "16px" },
  fontSizes: { xs: "0.75rem", sm: "0.8125rem", md: "0.875rem", lg: "1rem", xl: "1.125rem" },
  headings: {
    fontFamily: sansSerif,
    fontWeight: "600",
    sizes: {
      h1: { fontSize: "1.5rem", lineHeight: "1.25" },
      h2: { fontSize: "1.375rem", lineHeight: "1.3" },
      h3: { fontSize: "1.125rem", lineHeight: "1.35" },
      h4: { fontSize: "0.9375rem", lineHeight: "1.4" },
      h5: { fontSize: "0.875rem", lineHeight: "1.45" },
      h6: { fontSize: "0.8125rem", lineHeight: "1.5" },
    },
  },
  // Cards carry no shadow: a 1px border separates layers. Shadows are kept
  // for what floats above the page, menus, drawers and the save bar.
  shadows: {
    xs: "none",
    sm: "0 1px 2px rgba(16, 17, 20, 0.05)",
    md: "0 8px 24px -6px rgba(16, 17, 20, 0.14), 0 2px 6px -2px rgba(16, 17, 20, 0.06)",
    lg: "0 16px 40px -10px rgba(16, 17, 20, 0.2)",
    xl: "0 24px 48px -12px rgba(16, 17, 20, 0.25)",
  },
  components: {
    Card: {
      defaultProps: { radius: "lg", withBorder: true, shadow: "xs", padding: "lg" },
    },
    Anchor: {
      defaultProps: { c: "brand" },
    },
    Paper: {
      defaultProps: { radius: "md", withBorder: true },
    },
    Button: {
      defaultProps: { radius: "md", loaderProps: { type: "dots" } },
      styles: { root: { fontWeight: 500 } },
    },
    ActionIcon: {
      defaultProps: { radius: "md" },
    },
    // One rhythm for every field: label, then description, then the control,
    // with room between them. Inputs used to set radius and size one by one,
    // so the same form mixed three heights and two corner shapes.
    InputWrapper: {
      styles: {
        label: { fontWeight: 600, marginBottom: 4 },
        description: { marginBottom: 6, lineHeight: 1.45 },
        error: { marginTop: 6 },
      },
    },
    Input: {
      defaultProps: { radius: "md" },
    },
    TextInput: { defaultProps: { radius: "md" } },
    PasswordInput: { defaultProps: { radius: "md" } },
    NumberInput: { defaultProps: { radius: "md" } },
    Select: { defaultProps: { radius: "md", comboboxProps: { shadow: "md" } } },
    MultiSelect: { defaultProps: { radius: "md", comboboxProps: { shadow: "md" } } },
    TagsInput: { defaultProps: { radius: "md", comboboxProps: { shadow: "md" } } },
    Textarea: { defaultProps: { radius: "md" } },
    Switch: {
      styles: { label: { fontWeight: 500 }, description: { marginTop: 2 } },
    },
    Checkbox: {
      styles: { label: { fontWeight: 500 } },
    },
    // Status pills: rounded, sentence case, quiet weight.
    Badge: {
      defaultProps: { radius: "xl", variant: "light", tt: "none" },
      styles: { root: { fontWeight: 500, letterSpacing: 0 } },
    },
    Modal: {
      defaultProps: {
        radius: "lg",
        padding: "lg",
        centered: true,
        overlayProps: { backgroundOpacity: 0.32, blur: 1 },
        transitionProps: { transition: "pop", duration: 150 },
      },
      styles: { title: { fontWeight: 600, fontSize: "var(--mantine-font-size-lg)" } },
    },
    Drawer: {
      defaultProps: { overlayProps: { backgroundOpacity: 0.32, blur: 1 } },
      styles: { title: { fontWeight: 600, fontSize: "var(--mantine-font-size-lg)" } },
    },
    Tooltip: {
      defaultProps: { openDelay: 250, withArrow: true, arrowSize: 6 },
    },
    Menu: {
      defaultProps: { radius: "md", shadow: "md" },
    },
    Popover: {
      defaultProps: { radius: "md", shadow: "md" },
    },
    Table: {
      defaultProps: { verticalSpacing: "sm", horizontalSpacing: "md" },
    },
    Tabs: {
      defaultProps: { color: "ink" },
      styles: { tab: { fontWeight: 500 } },
    },
    Alert: {
      defaultProps: { radius: "md" },
    },
    Notification: {
      defaultProps: { radius: "md" },
    },
    Skeleton: {
      defaultProps: { radius: "md" },
    },
  },
});
