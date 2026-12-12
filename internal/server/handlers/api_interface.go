// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/domain/proxy"
	"github.com/gsoultan/gateon/internal/ebpf"
	"github.com/gsoultan/gateon/internal/tls"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// GlobalAndAuthAPI defines the API surface needed by global and auth REST handlers.
// Implementations (e.g. *api.ApiService) provide global config and auth operations.
// Use this interface for testability via mock injection.
type GlobalAndAuthAPI interface {
	GetGlobals() config.GlobalConfigStore
	GetTLSManager() tls.TLSManager
	GetEbpfManager() ebpf.Manager
	GetInvalidator() proxy.Invalidator
	UpdateGlobalConfig(ctx context.Context, req *gateonv1.UpdateGlobalConfigRequest) (*gateonv1.UpdateGlobalConfigResponse, error)
	IsSetupRequired(ctx context.Context, req *gateonv1.IsSetupRequiredRequest) (*gateonv1.IsSetupRequiredResponse, error)
	Setup(ctx context.Context, req *gateonv1.SetupRequest) (*gateonv1.SetupResponse, error)
	Login(ctx context.Context, req *gateonv1.LoginRequest) (*gateonv1.LoginResponse, error)
	ListUsers(ctx context.Context, req *gateonv1.ListUsersRequest) (*gateonv1.ListUsersResponse, error)
	UpdateUser(ctx context.Context, req *gateonv1.UpdateUserRequest) (*gateonv1.UpdateUserResponse, error)
	DeleteUser(ctx context.Context, req *gateonv1.DeleteUserRequest) (*gateonv1.DeleteUserResponse, error)
	ResetUserTwoFactor(ctx context.Context, req *gateonv1.ResetUserTwoFactorRequest) (*gateonv1.ResetUserTwoFactorResponse, error)
	ChangePassword(ctx context.Context, req *gateonv1.ChangePasswordRequest) (*gateonv1.ChangePasswordResponse, error)
	GetStatus(ctx context.Context, req *gateonv1.GetStatusRequest) (*gateonv1.GetStatusResponse, error)
	GetDiagnostics(ctx context.Context, req *gateonv1.GetDiagnosticsRequest) (*gateonv1.GetDiagnosticsResponse, error)
	ApplyRecommendation(ctx context.Context, req *gateonv1.ApplyRecommendationRequest) (*gateonv1.ApplyRecommendationResponse, error)
	TraceRoute(ctx context.Context, req *gateonv1.TraceRouteRequest) (*gateonv1.TraceRouteResponse, error)
	ValidateCORS(ctx context.Context, req *gateonv1.ValidateCORSRequest) (*gateonv1.ValidateCORSResponse, error)
	ListSecurityThreats(ctx context.Context, req *gateonv1.ListSecurityThreatsRequest) (*gateonv1.ListSecurityThreatsResponse, error)
	ListReputations(ctx context.Context, req *gateonv1.ListReputationsRequest) (*gateonv1.ListReputationsResponse, error)
	MitigateThreat(ctx context.Context, req *gateonv1.MitigateThreatRequest) (*gateonv1.MitigateThreatResponse, error)
	RemoveMitigatedThreat(ctx context.Context, req *gateonv1.RemoveMitigatedThreatRequest) (*gateonv1.RemoveMitigatedThreatResponse, error)
	GetCloudflareIPs(ctx context.Context, req *gateonv1.GetCloudflareIPsRequest) (*gateonv1.GetCloudflareIPsResponse, error)
	ListBuiltinCertificateAuthorities(ctx context.Context, req *gateonv1.ListBuiltinCertificateAuthoritiesRequest) (*gateonv1.ListBuiltinCertificateAuthoritiesResponse, error)
	InstallClamav(ctx context.Context, req *gateonv1.InstallClamavRequest) (*gateonv1.InstallClamavResponse, error)
	UninstallClamav(ctx context.Context, req *gateonv1.UninstallClamavRequest) (*gateonv1.UninstallClamavResponse, error)
	RunDeepScan(ctx context.Context, req *gateonv1.RunDeepScanRequest) (*gateonv1.RunDeepScanResponse, error)
	GetClamavScanStatus(ctx context.Context, req *gateonv1.GetClamavScanStatusRequest) (*gateonv1.GetClamavScanStatusResponse, error)
	Setup2FA(ctx context.Context, req *gateonv1.Setup2FARequest) (*gateonv1.Setup2FAResponse, error)
	Verify2FA(ctx context.Context, req *gateonv1.Verify2FARequest) (*gateonv1.Verify2FAResponse, error)
	GetSecurityThreat(ctx context.Context, req *gateonv1.GetSecurityThreatRequest) (*gateonv1.GetSecurityThreatResponse, error)
	AnalyzeConfig(ctx context.Context, req *gateonv1.AnalyzeConfigRequest) (*gateonv1.AnalyzeConfigResponse, error)
	AnalyzeLogs(ctx context.Context, req *gateonv1.AnalyzeLogsRequest) (*gateonv1.AnalyzeLogsResponse, error)
	TestAIProvider(ctx context.Context, req *gateonv1.TestAIProviderRequest) (*gateonv1.TestAIProviderResponse, error)
	TestCloudflareToken(ctx context.Context, req *gateonv1.TestCloudflareTokenRequest) (*gateonv1.TestCloudflareTokenResponse, error)
	PlanPublish(ctx context.Context, req *gateonv1.PlanPublishRequest) (*gateonv1.PublishPlan, error)
	Publish(ctx context.Context, req *gateonv1.ApplyPublishRequest) (*gateonv1.PublishResult, error)
	ListManagedCertificates(ctx context.Context, req *gateonv1.ListManagedCertificatesRequest) (*gateonv1.ListManagedCertificatesResponse, error)
	GetUpdateStatus(ctx context.Context, req *gateonv1.GetUpdateStatusRequest) (*gateonv1.GetUpdateStatusResponse, error)
	CheckForUpdate(ctx context.Context, req *gateonv1.CheckForUpdateRequest) (*gateonv1.CheckForUpdateResponse, error)
	InstallUpdate(ctx context.Context, req *gateonv1.InstallUpdateRequest) (*gateonv1.InstallUpdateResponse, error)
	RollbackUpdate(ctx context.Context, req *gateonv1.RollbackUpdateRequest) (*gateonv1.RollbackUpdateResponse, error)
}
