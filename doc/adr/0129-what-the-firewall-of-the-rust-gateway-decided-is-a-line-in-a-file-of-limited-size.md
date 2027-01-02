# 129. What the firewall of the Rust gateway decided is a line in a file of limited size

Date: 2027-01-02

## Status

Accepted. `sec` drives: the file is evidence, and is made of what attackers send. `mem` and
`ops` challenge what it takes of a small host's memory and disk.

## Context

The dashboard shows what is going on. Whoever looks into one refusal weeks later, or sends
everything to a system that gathers such, wants a file. The Go gateway has one, as JSON line
by line, and the settings that go with it: where it is, and whether requests are in it in
which nothing was found.

## Decision

**The names in a line are those of the Go gateway**, so that what reads them goes on working.
There are more: `detail`, `redacted`, and lines for what was refused without a rule, such as
a malformed request. A file about refusals that lacks some is no evidence.

**One request is one line in a file**, however many firewalls it passed that write into it.
What weighs most is told, with the rules of all.

**No request waits for the disk.** Lines are put into memory, up to 1, 4 or 8 MB by tier, and
written every second. What there is no room for is counted, and the log says how many.

**The file and the one before it stay within 32, 128 or 512 MB together**, by tier, or
`GATEON_WAF_AUDIT_LOG_MAX_MB`; 0 is for no limit. It is opened for each writing, so one that
was moved away is there again.

**What matched is in it, unless it may be a credential.** It is left out if the field is
named like one, if the field has one in it anywhere, if it is a cookie, and if it is a leak.
Then the line says where it was and how long.

**A route writes below `audit/waf` in the gateway's data and nowhere else.** Anybody who may
edit a middleware names that file. A path that leads out is refused when it is saved, and a
link that somebody laid there is not followed. Only the gateway's own settings, which an
administrator changes, may name a file anywhere. A relative name is below the data there too;
in the Go gateway it was wherever the process had been started.

## Consequences

- Up to a second of lines is lost if the process is killed. When it is stopped they are written.
- A disk that is full or a file that cannot be written does not stop a request. The log says
  it once, and the lines wait as long as there is room.
- A route whose firewall is the same as the gateway's is not looked through twice, so its
  lines are in the gateway's file, with the name of the route.
