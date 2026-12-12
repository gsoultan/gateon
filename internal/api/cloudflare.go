// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/gsoultan/gateon/internal/cloudflare"
	"github.com/gsoultan/gateon/internal/telemetry"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

func (s *ApiService) GetCloudflareIPs(ctx context.Context, _ *gateonv1.GetCloudflareIPsRequest) (*gateonv1.GetCloudflareIPsResponse, error) {
	// Bound to the caller's request, so an operator who navigates away, or a
	// cancelled RPC, does not leave the fetch running to its timeout.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/ips", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build cloudflare ips request: %w", err)
	}
	client := http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch cloudflare ips: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cloudflare api returned status: %d", resp.StatusCode)
	}

	var cfResp struct {
		Result struct {
			IPv4CIDRs []string `json:"ipv4_cidrs"`
			IPv6CIDRs []string `json:"ipv6_cidrs"`
		} `json:"result"`
		Success bool `json:"success"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&cfResp); err != nil {
		return nil, fmt.Errorf("failed to decode cloudflare response: %w", err)
	}

	if !cfResp.Success {
		return nil, errors.New("cloudflare api reported failure")
	}

	return &gateonv1.GetCloudflareIPsResponse{
		Ipv4Cidrs: cfResp.Result.IPv4CIDRs,
		Ipv6Cidrs: cfResp.Result.IPv6CIDRs,
	}, nil
}

func getPublicIP(ctx context.Context) string {
	return telemetry.GetPublicIP(ctx)
}

func isCloudflareReachable() (bool, time.Duration) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", "1.1.1.1:53", 2*time.Second)
	if err != nil {
		return false, 0
	}
	defer conn.Close()
	return true, time.Since(start)
}

// TestCloudflareToken asks Cloudflare whether the saved API token is active
// (ADR 0115). A failure is an answer, not an error: the dashboard shows the
// message beside the token field.
func (s *ApiService) TestCloudflareToken(ctx context.Context, _ *gateonv1.TestCloudflareTokenRequest) (*gateonv1.TestCloudflareTokenResponse, error) {
	cf := s.liveGlobalConfig(ctx).GetCloudflare()
	if cf.GetApiToken() == "" {
		return &gateonv1.TestCloudflareTokenResponse{Message: "No Cloudflare API token is saved."}, nil
	}
	st, err := cloudflare.New(cf.GetApiToken()).VerifyToken(ctx, cf.GetAccountId())
	res := &gateonv1.TestCloudflareTokenResponse{Configured: true}
	switch {
	case err != nil:
		res.Message = err.Error()
	case !st.Active():
		res.Message = "Cloudflare says the token is " + st.Status + "."
	default:
		res.Ok = true
		res.Message = "Cloudflare accepted the token."
	}
	return res, nil
}
