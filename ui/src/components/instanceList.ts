// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// A service's instances as an operator types them: a plain list of addresses,
// some with their own port and most sharing one. The Publish an app wizard and
// the service form read the same list the same way.

/** The most instances one paste or one wizard run adds. */
export const MAX_INSTANCES = 64;

/** Splits pasted text into one instance per line, comma or space. */
export function splitInstances(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Whether an instance names its own port: "10.0.0.12:9000" or "[fd00::1]:9000", not a bare "fd00::1". */
export function hasOwnPort(instance: string): boolean {
  const i = instance.trim();
  return /^\[.*\]:\d+$/.test(i) || (/:\d+$/.test(i) && i.indexOf(":") === i.lastIndexOf(":"));
}

/** An instance with the shared port, unless it names its own. */
export function instanceAddress(instance: string, port: string): string {
  const i = instance.trim();
  if (hasOwnPort(i)) return i;
  const host = i.includes(":") && !i.startsWith("[") ? `[${i}]` : i;
  return port.trim() ? `${host}:${port.trim()}` : host;
}
