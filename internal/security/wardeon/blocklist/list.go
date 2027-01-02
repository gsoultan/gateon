// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package blocklist is the gateway's block list as a Wardeon hub may use it
// (ADR 0117): what the hub has blocked is on the list every entrypoint and
// route enforces and the dashboard shows, and whom the gateway depends on is
// not blocked for it.
package blocklist

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/gsoultan/gateon/internal/audit"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/db"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/redis"
	"github.com/gsoultan/gateon/internal/security/wardeon"
	"github.com/gsoultan/gateon/internal/syncutil"
	"github.com/gsoultan/gateon/internal/telemetry"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// errHubBlockFailed is what the hub shows of a block that was not written. The
// log of the gateway has the rest.
var errHubBlockFailed = errors.New("the gateway could not write it to its block list; its log says why")

// ConfigSource is the global configuration, which also says when it changes.
type ConfigSource interface {
	Get(ctx context.Context) *gateonv1.GlobalConfig
	Subscribe(fn config.ConfigChangeFunc)
}

// ServiceLister is the services the gateway sends requests to.
type ServiceLister interface {
	List(ctx context.Context) []*gateonv1.Service
}

// Start lets a Wardeon hub block addresses here while the global
// configuration's wardeon section allows it (ADR 0117). As with export, the
// setting applies on save. It starts after the services are known: they are
// whom the hub must not have blocked.
func Start(ctx context.Context, configs ConfigSource, services ServiceLister) *wardeon.Blocker {
	blocker := wardeon.NewBlocker(&list{configs: configs, services: services})
	blocker.Apply(configs.Get(ctx).GetWardeon())
	configs.Subscribe(func(_, newCfg *gateonv1.GlobalConfig) {
		if newCfg != nil {
			blocker.Apply(newCfg.GetWardeon())
		}
	})
	go syncutil.Supervise(ctx.Done(), "Wardeon blocker", func() { blocker.Run(ctx) })
	wardeon.SetCurrentBlocker(blocker)
	return blocker
}

// list is the gateway's block list as a wardeon.BlockList.
type list struct {
	configs  ConfigSource
	services ServiceLister
}

func (l *list) Standing(ctx context.Context) ([]wardeon.Block, error) {
	all, err := telemetry.HubBlocks(ctx, wardeon.MaxHubBlocks)
	if err != nil {
		logger.L.LogError("cannot read what the Wardeon hub has blocked", "error", err)
		return nil, err
	}
	blocks := make([]wardeon.Block, len(all))
	for i, b := range all {
		blocks[i] = wardeon.Block(b)
	}
	return blocks, nil
}

func (l *list) Block(ctx context.Context, id uint64, ip string, d time.Duration) error {
	err := telemetry.BlockForHub(ctx, id, ip, d)
	var longer *telemetry.BlockedLongerError
	switch {
	case errors.As(err, &longer):
		return err
	case err != nil:
		logger.L.LogError("a block the Wardeon hub asked for could not be recorded", "ip", ip, "action", id, "error", err)
		return errHubBlockFailed
	}
	logger.L.LogWarn("address blocked for the Wardeon hub", "ip", ip, "action", id, "for", d)
	//nolint:contextcheck // it is kept though the call to the hub is over.
	audit.LogSystem("wardeon_block", "mitigation", fmt.Sprintf("Blocked for %s: the Wardeon hub asked for it in its action %d", d, id), ip)
	return nil
}

func (l *list) Release(ctx context.Context, b wardeon.Block) error {
	if err := telemetry.ReleaseForHub(ctx, telemetry.HubBlock(b)); err != nil {
		logger.L.LogError("a block could not be lifted for the Wardeon hub", "ip", b.IP, "action", b.ID, "error", err)
		return err
	}
	logger.L.LogInfo("block lifted for the Wardeon hub", "ip", b.IP, "action", b.ID)
	//nolint:contextcheck // as above.
	audit.LogSystem("wardeon_unblock", "mitigation", fmt.Sprintf("Unblocked: the Wardeon hub ended its action %d", b.ID), b.IP)
	return nil
}

func (l *list) Protected(ctx context.Context, ip netip.Addr) string {
	return protect(ctx, ip, l.needs(ctx))
}

// needs is whom the gateway could not work without.
func (l *list) needs(ctx context.Context) []dependency {
	c := l.configs.Get(ctx)
	needs := []dependency{{host: hostOf(c.GetWardeon().GetUrl()), what: "the Wardeon hub"}}
	add := func(what string, hosts ...string) {
		for _, h := range hosts {
			needs = append(needs, dependency{host: h, what: what})
		}
	}
	if opts, ok := redis.ResolveOptions(c.GetRedis(), os.Getenv); ok {
		for _, a := range opts.Addrs {
			add("this gateway's Redis", hostOf(a))
		}
	}
	for _, u := range []string{db.AuthDatabaseURL(c.GetAuth()), db.AuditDatabaseURL(c.GetAudit(), c.GetAuth())} {
		if strings.HasPrefix(u, "postgres") {
			add("a database of this gateway", hostOf(u))
		}
	}
	for _, s := range l.services.List(ctx) {
		what := "a backend of this gateway, of the service " + s.GetName()
		for _, t := range s.GetWeightedTargets() {
			add(what, hostOf(t.GetUrl()))
		}
		if name, ok := strings.CutPrefix(s.GetDiscoveryUrl(), "dns:"); ok {
			add(what, hostOf(name))
		}
	}
	return needs
}
