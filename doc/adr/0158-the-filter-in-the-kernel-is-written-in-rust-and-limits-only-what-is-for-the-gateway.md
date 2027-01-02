# 158. The filter in the kernel is written in Rust, and limits only what is for the gateway

Date: 2027-01-02

## Status

Accepted

## Context

Gateon can have the kernel drop packets before the system spends anything on
them: those of blocked addresses, those of who sends too many, and those for
the management port from who may not come there. In Go this is a C program of
about a thousand lines (ADR 0018), compiled with clang, and loaded with
`cilium/ebpf`. The gateway is to be Rust alone at the end.

Reading the C program for the port, with what the gateway tells it, showed six
things that it does and should not do:

1. It limits whatever a sender sends. What a backend answers comes in through
   the same card, so a large download from a backend is a flood to it.
2. It limits proxies, behind which everybody is, unless each is named.
3. Once somebody has knocked rightly, the port is open to that address until
   the gateway ends, whoever has the address by then.
4. Addresses that the gateway refused often are limited more strictly. What the
   gateway refuses includes mistakes, and behind one address may be an office,
   so one mistake became everybody's slow connection.
5. In traffic control it reads only the bytes that the driver left at hand. A
   packet whose headers are elsewhere passes without being looked at.
6. A knock at one port alone never opens anything, and a network on the
   allowlist is ignored.

## Decision

**The program is Rust** (`rust/gateon-kernel`), compiled to BPF with `aya-ebpf`
and loaded with `aya`, which needs no runtime of its own. It is a workspace of
its own, for its target has no standard library.

- It is compiled with the toolchain that the gateway is. The target's core
  library has to be compiled as well, which Rust does not promise to keep
  working, so `build.sh` sets `RUSTC_BOOTSTRAP`. The compiler's version is
  pinned, and a new one is tried by CI. The linker is a release of
  `bpf-linker`, fetched and compared with the digest in `build.sh`.
- `make rust-kernel` puts the result into `rust/target/kernel`, and the
  gateway's build script takes it in. A gateway that was built without it says so
  when the filter is asked for. A release cannot be built without it.
- Both programs, the one in the driver and the one in traffic control, call the
  same function for the verdict. So knocking works at both, which the C program
  could do in the driver alone.

**It was compared with the C program before it was changed.** With the rules of
the C program, both got the same nine million packets, whole, split, cut short,
with options and with odd headers, and the same tables. They agreed on each
verdict and on what was counted. The one difference was the knock at one port.

**Then it was changed:**

| | C | Rust |
| --- | --- | --- |
| Who is limited | whatever comes in | what is for a port that the gateway listens at |
| Proxies and addresses never to block | limited and blocked when asked | neither |
| How much | less for who was refused often | the same for all: `GATEON_KERNEL_MAX_PACKETS_PER_SECOND` (50 000), a tenth of it at once |
| A port opened by knocking | open until the end | shut after an hour in which it was not used |
| The allowlist | addresses | addresses and networks, 1 024 of each family |
| Headers that are not at hand | pass | are fetched and read |
| A setting that is saved | in force after a restart | in force at once, without attaching anew where that can be |

The limit is high on purpose. It is for floods. A client that downloads a
gigabit in a second sends tens of thousands of packets to say so, and is none.
Requests are counted by the gateway, which knows what they are.

**The gateway compares what is with what should be every five seconds**, and
changes what differs. A card that was made anew gets the filter again. What the
kernel refused is tried again after a minute, or at once when the settings
change, and is logged once. A new block is told at once.

**It is never what safety hangs on.** The gateway itself turns away everybody
whom the filter should have dropped. Where the table is full (65 536 IPv4
addresses, 16 384 IPv6 networks), or the filter cannot be attached, it costs
more and nothing gets in. The one thing that the filter does alone is to hide
the management port; the management listener has its own list and its sign-in.

**In what order:** a packet that would trigger CVE-2026-98432 is dropped before
all lists. Then comes the management port, before blocks and limits, so that
nobody who may go there can be locked out by a block. Then who is spared, who is
blocked, who opens connections without finishing any (64), and the limit.

**Nobody is shut out by a setting that cannot work.** Knocking without ports, or
at a port that the gateway listens at, and a list with nobody on it, are
refused when they are saved or, where that depends on something else, are not
carried out and are logged.

## Consequences

- Clang and the kernel's headers are needed by nothing in the Rust gateway.
- `make check-kernel` runs the filter in the kernel of the machine: each verdict
  at both hooks with `CAP_BPF` and `CAP_NET_ADMIN` alone, and real connections
  over a network card made for it, blocked and let in. It is a step of CI.
  `cargo test` names these tests as left out, since they need root.
- The program has no debug information and no BTF, so `bpftool prog dump` shows
  instructions without the lines they came from.
- Every table has a bound. Those that packets fill forget what was seen longest
  ago.
- It does not look into frames with a VLAN tag that the card left in place. They
  pass, and the gateway decides.
- If the gateway is killed, the kernel takes the filter away with it. Before
  Linux 5.9 (in the driver) and 6.6 (behind it) it stays until the next gateway
  replaces it.
- Balancing connections in the kernel is not done; the settings say that it is
  not available, as before.
- It says at `GET /v1/system/interfaces` whether knocking is in force
  (`portKnocking`), which the dashboard shows.
