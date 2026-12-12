// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../services/client";
import type { PublishRequestInit } from "../components/PublishApp/publishRequest";

/** What publishing would do; changes nothing (ADR 0115). */
export function usePlanPublish() {
  return useMutation({
    mutationFn: async (request: PublishRequestInit) => api.planPublish({ request }),
  });
}

/**
 * Publishes what the reviewed plan said, or nothing: the gateway refuses
 * when its own plan's hash differs from planHash.
 */
export function usePublish() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ request, planHash }: { request: PublishRequestInit; planHash: string }) =>
      api.publish({ request, planHash }),
    onSettled: () => {
      for (const key of ["routes", "services", "middlewares", "tlsoptions", "certificates", "managed-certificates"]) {
        queryClient.invalidateQueries({ queryKey: [key] });
      }
    },
  });
}

/** The certificates the gateway obtained and renews itself, without keys. */
export function useManagedCertificates() {
  return useQuery({
    queryKey: ["managed-certificates"],
    queryFn: async () => (await api.listManagedCertificates({ page: 0, pageSize: 100 })).certificates,
  });
}
