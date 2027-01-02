# 140. In Rust, others are asked about a client only after it did something

Date: 2027-01-02

## Status

Accepted. `sec` drives; `obs` challenges. The Rust form of the external IP reputation integrations.

## Context

AbuseIPDB, VirusTotal and AlienVault OTX say how sure they are that an address does harm. Each
question hands a visitor's address to somebody else and counts against a quota: 1,000 a day for a
free AbuseIPDB account, 500 a day and 4 a minute for a free VirusTotal one. The Go gateway asks about
every address with more than ten requests, so ordinary visitors use the quota up.

## Decision

**A client is asked about after something was found that counts against it**, and not before. Private
addresses, and those the operator never blocks, are never sent anywhere.

**No request waits.** One client a second is asked about in the background, at most 256 wait, and an
answer is good for an hour, for up to 4,096 clients. A client with IPv6 is its /64.

**A provider that does not answer is left alone**: for a minute, then two, up to an hour, or as long
as its `Retry-After` says up to a day. There is no setting for a quota, because the provider knows
what its account may do. As long as nobody answers, clients stay in the queue.

**What the surest says counts**, if it is above its own `confidence_threshold`, where 0 stands for 20.
It is a finding `reputation_hit`, and half of it is held against the client, which then may meet the
tarpit or the proof of work. It blocks nobody by itself.

**One or two engines of VirusTotal are a doubt**, and count 10. Out of engines that only say yes or
no the Go gateway makes two of two 100%, which would hold a mistake of two vendors against a visitor.

**Settings that cannot work are refused when they are saved**: an unknown provider, a threshold that
is not from 0 to 100, a key with a line break in it.

## Consequences

- An address that only reads pages is never asked about, however much it reads.
- OTX is asked about IPv6 addresses as such. The Go gateway asks for them as IPv4.
- VirusTotal does not allow its free account in commercial products; that is the operator's to weigh.
