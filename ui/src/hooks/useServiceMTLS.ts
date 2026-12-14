// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../services/client";

/** Page size of a service's certificate list; the gateway caps it at 100. */
export const CERTIFICATES_PAGE_SIZE = 50;

const key = (serviceId: string) => ["service-certificates", serviceId];

/** A service's instance certificates, without keys, and whether it uses mutual TLS. */
export function useServiceCertificates(serviceId: string, page: number) {
  return useQuery({
    queryKey: [...key(serviceId), page],
    queryFn: () => api.listServiceInstanceCertificates({ serviceId, page, pageSize: CERTIFICATES_PAGE_SIZE }),
    placeholderData: keepPreviousData,
  });
}

/** Turns presenting the gateway's certificate to the service on or off. */
export function useSetServiceMutualTLS(serviceId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (enabled: boolean) => api.setServiceMutualTLS({ serviceId, enabled }),
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: key(serviceId) });
      queryClient.invalidateQueries({ queryKey: ["services"] });
      queryClient.invalidateQueries({ queryKey: ["managed-certificates"] });
    },
  });
}

/** Issues a certificate for one instance; the key is in the answer only. */
export function useIssueInstanceCertificate(serviceId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (instance: string) => api.issueServiceInstanceCertificate({ serviceId, instance }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: key(serviceId) }),
  });
}

/** Revokes one of the service's instance certificates. */
export function useRevokeInstanceCertificate(serviceId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (serial: string) => api.revokeServiceInstanceCertificate({ serviceId, serial }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: key(serviceId) }),
  });
}
