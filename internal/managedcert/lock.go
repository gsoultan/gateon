// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	redigo "github.com/redis/go-redis/v9"
)

// lockKey is the Redis key replicas take before renewing.
const lockKey = "gateon:managedcert:renew"

// lockTTL outlives one pass (four renewals of at most two minutes each) and
// expires before the next, so a replica that dies holding it delays renewal
// by one pass at most.
const lockTTL = 30 * time.Minute

// RedisLock is a Renewer.Lock over Redis: one replica renews per pass. The
// release deletes the key only if this replica still holds it.
func RedisLock(rdb redigo.Cmdable) func(ctx context.Context) (func(), bool) {
	return func(ctx context.Context) (func(), bool) {
		var b [16]byte
		_, _ = rand.Read(b[:])
		token := hex.EncodeToString(b[:])
		ok, err := rdb.SetNX(ctx, lockKey, token, lockTTL).Result()
		if err != nil || !ok {
			return nil, false
		}
		return func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = releaseScript.Run(ctx, rdb, []string{lockKey}, token).Err()
		}, true
	}
}

var releaseScript = redigo.NewScript(`if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) end return 0`)
