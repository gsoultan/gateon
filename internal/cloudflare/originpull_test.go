// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package cloudflare

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// The zone-level Authenticated Origin Pulls calls, by method and path as
// Cloudflare documents them, with the body field names it expects.
func TestOriginPullCertCalls(t *testing.T) {
	var seen []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["certificate"] != "CERT" || body["private_key"] != "KEY" || len(body) != 2 {
				t.Errorf("body %v", body)
			}
		}
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"aop1","status":"pending_deployment","issuer":"Gateon"}}`))
	})
	ctx := context.Background()
	up, err := c.UploadOriginPullCert(ctx, "z1", "CERT", "KEY")
	if err != nil || up.ID != "aop1" || up.Active() {
		t.Fatalf("upload %+v, %v", up, err)
	}
	if _, err := c.GetOriginPullCert(ctx, "z1", "aop1"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteOriginPullCert(ctx, "z1", "aop1"); err != nil {
		t.Fatal(err)
	}
	want := []string{"POST /zones/z1/origin_tls_client_auth", "GET /zones/z1/origin_tls_client_auth/aop1",
		"DELETE /zones/z1/origin_tls_client_auth/aop1"}
	if len(seen) != len(want) {
		t.Fatalf("calls %v", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("call %d is %q, want %q", i, seen[i], want[i])
		}
	}
	if _, err := c.UploadOriginPullCert(ctx, "z1", "CERT", ""); err == nil {
		t.Fatal("uploaded without a key")
	}
	if err := c.DeleteOriginPullCert(ctx, "z1", ""); err == nil || len(seen) != 3 {
		t.Fatal("deleted without an id, or called Cloudflare for it")
	}
}
