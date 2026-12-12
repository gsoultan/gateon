// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/gsoultan/gateon/internal/api"
	"github.com/gsoultan/gateon/internal/audit"
	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/authz/routebind"
	"github.com/gsoultan/gateon/internal/domain/canary"
	"github.com/gsoultan/gateon/internal/domain/service"
	"github.com/gsoultan/gateon/internal/request"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	"google.golang.org/protobuf/proto"
)

func registerServiceHandlers(mux *http.ServeMux, apiService *api.ApiService, d *Deps) {
	registerServiceMTLSHandlers(mux, apiService)
	mux.HandleFunc("GET /v1/services", func(w http.ResponseWriter, r *http.Request) {
		if !RequirePermission(w, r, auth.ActionRead, auth.ResourceServices) {
			return
		}
		page, pageSize, search := ParsePagination(r)
		svcs, total := d.ServiceService.ListPaginated(r.Context(), page, pageSize, search)
		WriteProtoResponse(w, http.StatusOK, &gateonv1.ListServicesResponse{
			Services: svcs, TotalCount: total, Page: page, PageSize: pageSize,
		})
	})
	mux.HandleFunc("PUT /v1/services", func(w http.ResponseWriter, r *http.Request) {
		if !RequirePermission(w, r, auth.ActionWrite, auth.ResourceServices) {
			return
		}
		var svc gateonv1.Service
		if err := DecodeRequestBody(r, &svc); err != nil {
			WriteHTTPError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := d.ServiceService.SaveService(r.Context(), &svc); err != nil {
			if errors.Is(err, routebind.ErrRequiresAdmin) {
				WriteHTTPError(w, http.StatusForbidden, err.Error())
				return
			}
			if errors.Is(err, service.ErrInvalidService) {
				WriteHTTPError(w, http.StatusBadRequest, err.Error())
				return
			}
			WriteHTTPError(w, http.StatusInternalServerError, "failed to save service")
			return
		}

		// Audit Log
		userID := auditUser(r)
		audit.Log(r.Context(), userID, "save", "service", "Saved service: "+svc.Id, request.ClientAddr(r))

		WriteProtoResponse(w, http.StatusOK, &svc)
	})
	mux.HandleFunc("POST /v1/services/canary", func(w http.ResponseWriter, r *http.Request) {
		if !RequirePermission(w, r, auth.ActionWrite, auth.ResourceServices) {
			return
		}
		var req gateonv1.StartCanaryRequest
		if err := DecodeRequestBody(r, &req); err != nil {
			WriteHTTPError(w, http.StatusBadRequest, err.Error())
			return
		}
		taskID, err := d.CanaryService.StartCanary(r.Context(), &req)
		if errors.Is(err, canary.ErrNotRunnable) {
			// Our own message, saying what to change -- not an internal error.
			WriteHTTPError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err != nil {
			WriteHTTPError(w, http.StatusInternalServerError, "failed to start canary deployment")
			return
		}
		WriteProtoResponse(w, http.StatusOK, &gateonv1.StartCanaryResponse{Success: true, TaskId: taskID})
	})
	mux.HandleFunc("DELETE /v1/services/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !RequirePermission(w, r, auth.ActionWrite, auth.ResourceServices) {
			return
		}
		id := r.PathValue("id")
		if id == "" {
			WriteHTTPError(w, http.StatusBadRequest, "missing service id")
			return
		}
		if err := d.ServiceService.DeleteService(r.Context(), id); err != nil {
			WriteHTTPError(w, http.StatusInternalServerError, "failed to delete service")
			return
		}

		// Audit Log
		userID := auditUser(r)
		audit.Log(r.Context(), userID, "delete", "service", "Deleted service: "+id, request.ClientAddr(r))

		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /v1/discover/grpc", func(w http.ResponseWriter, r *http.Request) {
		if !RequirePermission(w, r, auth.ActionWrite, auth.ResourceServices) {
			return
		}
		var req gateonv1.DiscoverGrpcServicesRequest
		if err := DecodeRequestBody(r, &req); err != nil {
			WriteHTTPError(w, http.StatusBadRequest, err.Error())
			return
		}
		resp, err := apiService.DiscoverGrpcServices(r.Context(), &req)
		if err != nil {
			WriteHTTPError(w, http.StatusInternalServerError, err.Error())
			return
		}
		WriteProtoResponse(w, http.StatusOK, resp)
	})
}

// ServiceMTLSAPI is mutual TLS to services (ADR 0115, phase 2): the same
// methods the RPCs call, so REST is held to the same checks.
type ServiceMTLSAPI interface {
	SetServiceMutualTLS(ctx context.Context, req *gateonv1.SetServiceMutualTLSRequest) (*gateonv1.SetServiceMutualTLSResponse, error)
	IssueServiceInstanceCertificate(ctx context.Context, req *gateonv1.IssueServiceInstanceCertificateRequest) (*gateonv1.IssueServiceInstanceCertificateResponse, error)
	RevokeServiceInstanceCertificate(ctx context.Context, req *gateonv1.RevokeServiceInstanceCertificateRequest) (*gateonv1.RevokeServiceInstanceCertificateResponse, error)
	ListServiceInstanceCertificates(ctx context.Context, req *gateonv1.ListServiceInstanceCertificatesRequest) (*gateonv1.ListServiceInstanceCertificatesResponse, error)
}

// registerServiceMTLSHandlers serves mutual TLS to services. The gate here
// is the one on gRPC; the service method checks the rest.
func registerServiceMTLSHandlers(mux *http.ServeMux, svc ServiceMTLSAPI) {
	mux.HandleFunc("PUT /v1/services/{id}/mtls", func(w http.ResponseWriter, r *http.Request) {
		var req gateonv1.SetServiceMutualTLSRequest
		if !RequirePermission(w, r, auth.ActionWrite, auth.ResourceServices) || !DecodeProtoRequest(w, r, &req) {
			return
		}
		req.ServiceId = r.PathValue("id")
		writeResult(w, func() (proto.Message, error) { return svc.SetServiceMutualTLS(r.Context(), &req) })
	})
	mux.HandleFunc("GET /v1/services/{id}/certificates", func(w http.ResponseWriter, r *http.Request) {
		if !RequirePermission(w, r, auth.ActionRead, auth.ResourceServices) {
			return
		}
		page, pageSize, _ := ParsePagination(r)
		req := &gateonv1.ListServiceInstanceCertificatesRequest{ServiceId: r.PathValue("id"), Page: page, PageSize: pageSize}
		writeResult(w, func() (proto.Message, error) { return svc.ListServiceInstanceCertificates(r.Context(), req) })
	})
	mux.HandleFunc("POST /v1/services/{id}/certificates", func(w http.ResponseWriter, r *http.Request) {
		var req gateonv1.IssueServiceInstanceCertificateRequest
		if !RequirePermission(w, r, auth.ActionWrite, auth.ResourceServices) || !DecodeProtoRequest(w, r, &req) {
			return
		}
		req.ServiceId = r.PathValue("id")
		writeResult(w, func() (proto.Message, error) { return svc.IssueServiceInstanceCertificate(r.Context(), &req) })
	})
	mux.HandleFunc("DELETE /v1/services/{id}/certificates/{serial}", func(w http.ResponseWriter, r *http.Request) {
		if !RequirePermission(w, r, auth.ActionWrite, auth.ResourceServices) {
			return
		}
		req := &gateonv1.RevokeServiceInstanceCertificateRequest{ServiceId: r.PathValue("id"), Serial: r.PathValue("serial")}
		writeResult(w, func() (proto.Message, error) { return svc.RevokeServiceInstanceCertificate(r.Context(), req) })
	})
}

// writeResult writes call's response, or its refusal.
func writeResult(w http.ResponseWriter, call func() (proto.Message, error)) {
	res, err := call()
	if err != nil {
		writeServiceRefusal(w, err)
		return
	}
	WriteProtoResponse(w, http.StatusOK, res)
}
