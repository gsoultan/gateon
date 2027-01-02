# 131. The Rust gateway writes each WebSocket message anew after it has read it

Date: 2027-01-02

## Status

Accepted. `sec` drives; `mem` challenges what a connection may hold; `net` challenges what
is done to the connection. What the setting means is ADR 0096 and stays; this is how the Rust
gateway does it, and where it does something else.

## Context

With `websocket_inspection` on, the firewall judges what a client says before the backend
gets it. The Go gateway keeps the frames as they came beside the message it puts together
from them, and lets those frames go when the message is good. So a fragmented message is held
twice, its heads count against a second limit, and the backend puts it together again for
itself from bytes that the gateway read in its own way.

## Decision

**The backend gets one frame for each message, written from what was judged.** There is no
second reading that could differ. Only the message itself is held, once, and a client that
sends empty fragments for ever fills nothing. What is larger than the limit ends the
connection with 1009; only where every firewall just watches does it go on unread, as it came.

**Why a client hangs up is judged too.** It is up to 123 bytes of text that an application
reads. The Go gateway passes it on. What a ping holds is not judged: no application sees it.

**A message that has to wait too long for its turn ends the connection with 1013**, "try
again later". Large ones share the places that large request bodies have.

**Each message is written down when it is judged**, and not when the connection ends, which
may be hours later.

**Every connection of this kind has an end, judged or not.** The Rust gateway had kept one
open for as long as either side liked. `GATEON_STREAM_IDLE_TIMEOUT` (five minutes) and
`GATEON_STREAM_MAX_LIFETIME` (four hours) hold for it now, as they do in the Go gateway.

## Consequences

- A connection holds nothing between messages but at most 4 KiB. While a message comes it
  holds what has come of it, and never more than the limit: 16, 64 or 256 KiB by tier.
- A message in parts reaches the backend when its last part is there.
- A connection keeps the firewall it was opened with. An exception or a new rule holds for
  the next one.
- What the backend says is not looked at, as before.
- The counter `gateon_middleware_waf_websocket_closed_total` comes with the other metrics.
