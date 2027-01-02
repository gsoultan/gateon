// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package wardeon

import (
	"errors"
	"strings"
	"testing"
	"time"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		cfg  *gateonv1.WardeonConfig
		want error
	}{
		{"absent", nil, nil},
		{"off and empty", &gateonv1.WardeonConfig{}, nil},
		{"on with no URL", &gateonv1.WardeonConfig{Enabled: true}, ErrURLRequired},
		{"loopback hub, no token", &gateonv1.WardeonConfig{Enabled: true, Url: "http://127.0.0.1:7880"}, nil},
		{"loopback hub with token", &gateonv1.WardeonConfig{Enabled: true, Url: "http://localhost:7880", Token: "t"}, nil},
		{"IPv6 loopback with token", &gateonv1.WardeonConfig{Enabled: true, Url: "http://[::1]:7880", Token: "t"}, nil},
		{"remote https with token", &gateonv1.WardeonConfig{Enabled: true, Url: "https://siem.example:7880", Token: "t"}, nil},
		{"remote http with token", &gateonv1.WardeonConfig{Enabled: true, Url: "http://siem.example:7880", Token: "t"}, ErrTokenInClear},
		{"remote http with token, off", &gateonv1.WardeonConfig{Url: "http://10.0.0.5:7880", Token: "t"}, ErrTokenInClear},
		{"remote http, no token", &gateonv1.WardeonConfig{Enabled: true, Url: "http://10.0.0.5:7880"}, nil},
		{"a name that only resolves to loopback", &gateonv1.WardeonConfig{Enabled: true, Url: "http://127.0.0.1.nip.io", Token: "t"}, ErrTokenInClear},
		{"may block, with no token", &gateonv1.WardeonConfig{Enabled: true, Url: "http://127.0.0.1:7880", MayBlock: true}, ErrBlockNeedsToken},
		{"may block, with one", &gateonv1.WardeonConfig{Enabled: true, Url: "http://127.0.0.1:7880", Token: "t", MayBlock: true}, nil},
		{"may block, off", &gateonv1.WardeonConfig{Url: "http://127.0.0.1:7880", MayBlock: true}, nil},
		{"not http", &gateonv1.WardeonConfig{Enabled: true, Url: "ftp://hub"}, ErrURLScheme},
		{"no host", &gateonv1.WardeonConfig{Enabled: true, Url: "http://"}, ErrURLShape},
		{"credentials in URL", &gateonv1.WardeonConfig{Enabled: true, Url: "https://u:p@hub"}, ErrURLShape},
		{"query", &gateonv1.WardeonConfig{Enabled: true, Url: "https://hub/?x=1"}, ErrURLShape},
		{"long sender", &gateonv1.WardeonConfig{Sender: strings.Repeat("a", 129)}, ErrSender},
		{"control character in sender", &gateonv1.WardeonConfig{Sender: "edge\n1"}, ErrSender},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := Validate(c.cfg); !errors.Is(err, c.want) {
				t.Errorf("Validate = %v, want %v", err, c.want)
			}
		})
	}
}

func TestSettingsFromDefaultsTheSender(t *testing.T) {
	if _, on := SettingsFrom(&gateonv1.WardeonConfig{Url: "http://127.0.0.1:7880"}); on {
		t.Error("a disabled section is in force")
	}
	s, on := SettingsFrom(&gateonv1.WardeonConfig{Enabled: true, Url: " http://127.0.0.1:7880 "})
	if !on || s.URL != "http://127.0.0.1:7880" || s.Sender != DefaultSender() {
		t.Errorf("settings = %+v, %v", s, on)
	}
}

func TestBoundCutsOnARuneBoundaryAndCountsWhatItCut(t *testing.T) {
	fields := make([]Field, maxFields+3)
	for i := range fields {
		fields[i] = Field{Name: "f", Value: "v"}
	}
	e := Event{Time: time.Now(), Message: strings.Repeat("é", maxMessageBytes), Fields: fields}
	e.bound()
	if len(e.Message) > maxMessageBytes || !strings.HasSuffix(e.Message, "é") {
		t.Errorf("message cut to %d bytes, ending %q", len(e.Message), e.Message[len(e.Message)-2:])
	}
	if len(e.Fields) != maxFields || e.Lost != 4 {
		t.Errorf("%d fields, lost %d; want %d fields and 3 fields plus the message counted", len(e.Fields), e.Lost, maxFields)
	}
}

func TestSeverityWords(t *testing.T) {
	for word, want := range map[string]string{
		"critical": "SEVERITY_CRITICAL", "High": "SEVERITY_HIGH", "warning": "SEVERITY_MEDIUM",
		"low": "SEVERITY_LOW", "info": "SEVERITY_INFO", "": "SEVERITY_UNSPECIFIED",
	} {
		if got := severityOf(word).String(); got != want {
			t.Errorf("severityOf(%q) = %s, want %s", word, got, want)
		}
	}
}
