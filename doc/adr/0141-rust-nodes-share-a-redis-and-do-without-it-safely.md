# 141. Rust nodes share a Redis, and do without it safely

Date: 2027-01-02

## Status

Accepted. `net` drives; `sec` and `mem` challenge.

## Context

Nodes behind one address can count requests, keep answers, look up API keys and learn of revoked
tokens in one Redis. Requests wait for it, so a Redis that is slow or gone must neither stop the
gateway nor open it.

## Decision

**The client is `dbio-redis`**, on kinetio. Each core has one connection for all of its requests, and
what they ask while an answer is on its way goes out together. Of a cluster, which is meant by more
than one address, a core has up to eight.

**An answer has 500 ms.** After that the Redis is left alone for a second, then one request tries it
again and the others are told at once. The log has one line when it goes and one when it is back.

**What happens without it depends on what was asked:**

| Setting | Without Redis |
| :--- | :--- |
| `ratelimit`, `storage: redis` | Each node counts alone, so the limit still holds on each |
| `cache`, `storage: redis` | The backend is asked |
| `auth`, `use_redis` | No key is accepted |
| `auth`, `enable_revocation` | No token with an id is accepted |

The Go gateway lets every request pass a rate limit when Redis is down.

**A shared limit is the same as one of a single node**: a bucket that fills, in one key for each
client, which a script changes at once by the Redis server's clock. The Go gateway keeps an entry for
each request of the last minute, those it refused too, so a flood fills the Redis and a client that
keeps trying is never let in again.

**Keys of Redis that operators write stay as they are**: `<redis_prefix><key>` and
`<revocation_prefix><jti>`. What the gateway writes itself begins with `gateon:rate:` and
`gateon:cache:v2:` and names the route and the middleware.

**`REDIS_ADDR`, `REDIS_PASSWORD` and `REDIS_DB` are heard first.** A Redis that is changed in the
settings is used from the next request on, where the Go gateway needs a restart. One that is switched
on without an address, or a cluster with a database other than 0, is refused when it is saved.

## Consequences

- A limit on all nodes costs each request a round trip to the Redis.
- `max_entries` of a shared cache has no meaning; the Redis drops what it has no room for, so it needs
  a `maxmemory` and a policy such as `volatile-lru`.
- The connection is not encrypted, as before. The Redis belongs in a private network.
- Not shared yet: certificates from ACME, and the news that something was changed on another node.
