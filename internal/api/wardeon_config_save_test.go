// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package api

import (
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/gsoultan/gateon/internal/auth"
	"github.com/gsoultan/gateon/internal/config/storedsecret"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// The Wardeon settings are saved through UpdateGlobalConfig, which REST
// (PUT /v1/global), Connect and gRPC share, so these hold on every transport
// (ADR 0116). secretLadenGlobalConfig stores a token for https://siem.example.

func saveWardeon(t *testing.T, role string, edit func(*gateonv1.WardeonConfig)) (*ApiService, error) {
	t.Helper()
	svc := &ApiService{Globals: globalRegistryWithSecrets(t)}
	update := proto.Clone(svc.Globals.Get(withRole(role))).(*gateonv1.GlobalConfig)
	storedsecret.Mask(update) // what the dashboard read, and sends back
	edit(update.Wardeon)
	_, err := svc.UpdateGlobalConfig(withRole(role), &gateonv1.UpdateGlobalConfigRequest{Config: update})
	return svc, err
}

// Where every security event goes is administrator-only: an operator who
// could set it could read the gateway's attack traffic from a server of
// their own.
func TestWardeonSettingsAreAdministratorOnly(t *testing.T) {
	_, err := saveWardeon(t, auth.RoleOperator, func(w *gateonv1.WardeonConfig) { w.Sender = "renamed" })
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("operator changed the Wardeon settings: err = %v, want PermissionDenied", err)
	}
}

// The stored token goes only to the hub it was entered for.
func TestWardeonTokenIsNotKeptForANewHub(t *testing.T) {
	_, err := saveWardeon(t, auth.RoleAdmin, func(w *gateonv1.WardeonConfig) { w.Url = "https://collector.example" })
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("stored token re-pointed: err = %v, want InvalidArgument", err)
	}
	svc, err := saveWardeon(t, auth.RoleAdmin, func(w *gateonv1.WardeonConfig) { w.Sender = "gateon@edge-2" })
	if err != nil {
		t.Fatalf("an unrelated change with the placeholder: %v", err)
	}
	if got := svc.Globals.Get(withRole(auth.RoleAdmin)).GetWardeon(); got.GetToken() != "WARDEON-TOKEN" || got.GetSender() != "gateon@edge-2" {
		t.Errorf("stored Wardeon settings = %+v; want the token kept and the sender changed", got)
	}
}

// A token over plain http:// to another host is readable by anyone on the
// path, so the save is refused; the same hub on this host's loopback is not.
func TestWardeonSaveRefusesATokenInTheClear(t *testing.T) {
	_, err := saveWardeon(t, auth.RoleAdmin, func(w *gateonv1.WardeonConfig) {
		w.Url, w.Token = "http://siem.example:7880", "NEW-TOKEN"
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("token over plain http saved: err = %v, want InvalidArgument", err)
	}
	if _, err := saveWardeon(t, auth.RoleAdmin, func(w *gateonv1.WardeonConfig) {
		w.Url, w.Token = "http://127.0.0.1:7880", "NEW-TOKEN"
	}); err != nil {
		t.Fatalf("a loopback hub with a token: %v", err)
	}
}

func TestWardeonSaveRefusesEnablingWithNoHub(t *testing.T) {
	_, err := saveWardeon(t, auth.RoleAdmin, func(w *gateonv1.WardeonConfig) { w.Url, w.Token = "", "" })
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("export enabled with no URL saved: err = %v, want InvalidArgument", err)
	}
}

// Who may let the hub block addresses is who may say where the hub is, and the
// hub has to be one that knows this gateway.
func TestWardeonSaveOfThePermissionToBlock(t *testing.T) {
	_, err := saveWardeon(t, auth.RoleOperator, func(w *gateonv1.WardeonConfig) { w.MayBlock = true })
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("operator let the hub block: err = %v, want PermissionDenied", err)
	}
	_, err = saveWardeon(t, auth.RoleAdmin, func(w *gateonv1.WardeonConfig) { w.MayBlock, w.Token = true, "" })
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("without a token: err = %v, want InvalidArgument", err)
	}
	svc, err := saveWardeon(t, auth.RoleAdmin, func(w *gateonv1.WardeonConfig) { w.MayBlock = true })
	if err != nil || !svc.Globals.Get(withRole(auth.RoleAdmin)).GetWardeon().GetMayBlock() {
		t.Errorf("with the stored token: err = %v, or it was not saved", err)
	}
}
