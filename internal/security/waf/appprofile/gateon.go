// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package appprofile

import (
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/ruleset/core"
	"github.com/gsoultan/gwaf/types"
)

// An app profile is a statement about an application, not about a ruleset: this
// field is stored and displayed, never executed or queried. gwaf answers it for
// the rules gwaf ships, and cannot answer it for the rules gateon adds on top —
// it has never heard of them.
//
// So a paste service selecting `issue_tracker` had gwaf's exceptions applied and
// gateon's own rules still refusing the same content. Measured on the benign
// corpus at paranoia 2: a pasted nginx config and a `.env.example` blocked on
// 1150003, a GitHub Actions workflow and a markdown README blocked on 1151008 —
// all four already scoped to the operator's paste routes, and all four refused by
// rules no profile had ever been able to name.
//
// The premise is the same one gwaf states and the same one that makes the whole
// mechanism safe: these are exceptions scoped to named paths and fields, never a
// weaker ruleset. `TestGateonProfileRulesAreScopedNotAGlobalOff` pins that the
// same payload elsewhere still blocks.

// gateonRules names the gateon-authored rules each profile must also
// exempt, alongside the ones gwaf contributes.
//
// Adding an entry is a security decision and should read like one. The test for
// each is not "does this rule produce a false positive here" — every rule does,
// on an application built to store attack text — but "is this field genuinely
// displayed rather than acted on". A rule whose finding would still be dangerous
// in stored content does not belong here at any paranoia level.
var gateonRules = map[Profile][]types.RuleID{
	IssueTracker: {
		// 1150003, "SSRF attempt against an internal target": matches
		// 127.0.0.1, localhost and the cloud metadata hosts in an argument.
		//
		// An SSRF finding is about a URL the *server* will fetch. A paste service
		// stores the string and renders it; nothing dials it. Configuration is
		// the single most pasted category of text there is, and an nginx
		// `proxy_pass http://127.0.0.1:8080` or a `.env.example` carrying
		// `postgres://user:pass@localhost:5432` is the ordinary shape of it.
		1150003,
	},
}

// counterparts names, for a gwaf detector, the other rules that look for the same
// thing in the same place: gateon's, and gwaf's own at Medium confidence, which
// paranoia 2 loads and which gwaf's platform profiles leave out.
//
// A profile that says "this field is displayed, never executed" has answered for
// the pair: PHP in a comment is no more executed when a substring finds it than
// when a parser does. So where a profile exempts the detector on a path and a
// field, its counterparts are exempt there too, and nowhere else.
//
// Up to gwaf v0.7.0 none of this was needed, for a bad reason: an exempted match
// ended evaluation, so every rule after it, these included, was switched off for
// the whole request. Sending what one field was exempted for hid an attack in
// any other. With that fixed, each rule that should stay quiet has to be named.
var counterparts = map[types.RuleID][]types.RuleID{
	// "<?php" in an argument, and the names of PHP's dangerous functions.
	core.IDPHPSemantic: {1100005, 1210003, core.IDPHPSuspicious},
	// A separator followed by a command's name: `| sh`, `&& make test`.
	core.IDShelliSemantic: {1151002, 1151008, core.IDShelliSuspicious},
	// "<script", an inline handler, and the calls obfuscated scripts use.
	core.IDXSSSemantic: {1141000, 1141002, 1210002, core.IDXSSSuspicious},
	// A tautology, a time delay and a schema table.
	core.IDSQLiSemantic: {1140001, 1140000, 1140002, core.IDSQLiSuspicious},
}

// GateonExceptions returns gateon's own contribution to a profile.
//
// The shape deliberately mirrors gwaf's: the same default path and field names,
// so that an install which configures no scope behaves consistently across both
// halves, and one which does gets both re-pointed by ApplyScope.
// A keyed exception is what that function re-scopes, so these carry keys.
func GateonExceptions(p Profile) []rules.Exception {
	const note = "this application stores attack payloads as content by design; " +
		"the field is displayed, never executed or queried (gateon rule)"

	var out []rules.Exception
	if shipped, ok := byName[p]; ok {
		for _, e := range shipped() {
			for _, id := range counterparts[e.RuleID] {
				twin := e
				twin.RuleID = id
				out = append(out, twin)
			}
		}
	}
	for _, id := range gateonRules[p] {
		for _, k := range []string{"description", "body"} {
			out = append(out, rules.Exception{
				RuleID: id, Path: "/rest/api/*", Target: types.TargetArgs, Key: k, Note: note,
			})
		}
	}
	return out
}
