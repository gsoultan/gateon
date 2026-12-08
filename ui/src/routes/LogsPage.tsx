// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Box } from '@mantine/core'
import LiveLogs from '../components/LiveLogs'

export default function LogsPage() {
  // Fill the content panel. Offsets: the AppShell header (collapsed on
  // desktop), the panel's 8px margins and its 28px top and 44px bottom
  // padding (layout.module.css). dvh keeps mobile browser chrome honest.
  return (
    <Box
      style={{
        height:
          'calc(100dvh - var(--app-shell-header-height, 0px) - 88px)',
        minHeight: 320,
      }}
    >
      <LiveLogs fill />
    </Box>
  )
}
