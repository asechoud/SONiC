# BMP over TLS for External Collectors in SONiC

## High Level Design Document

| Item | Value |
|------|-------|
| Feature | TLS 1.3 transport with mutual authentication for BMP sessions to external collectors |
| Depends on | BMP external collector support, [sonic-net/SONiC PR #2366](https://github.com/sonic-net/SONiC/pull/2366) and [sonic-net/sonic-buildimage PR #24965](https://github.com/sonic-net/sonic-buildimage/pull/24965) |
| Protocol reference | [draft-hmntsharma-grow-bmp-over-tls-02](https://datatracker.ietf.org/doc/draft-hmntsharma-grow-bmp-over-tls/02/) (BMPS) |

## Table of Contents

- [Revision](#revision)
- [Scope](#scope)
- [Definitions and Abbreviations](#definitions-and-abbreviations)
- [1. Introduction](#1-introduction)
  - [1.1 Feature Overview](#11-feature-overview)
  - [1.2 Requirements](#12-requirements)
- [2. Design](#2-design)
  - [2.1 Architecture Overview](#21-architecture-overview)
  - [2.2 Design Options](#22-design-options)
  - [2.3 Data Model](#23-data-model)
  - [2.4 Component Design](#24-component-design)
  - [2.5 Session Lifecycle](#25-session-lifecycle)
  - [2.6 Configuration Flows](#26-configuration-flows)
- [3. Multi-ASIC, Warm/Fast Reboot and Config Reload](#3-multi-asic-warmfast-reboot-and-config-reload)
- [4. Security Considerations](#4-security-considerations)
- [5. Limitations and Non-Goals](#5-limitations-and-non-goals)
- [6. Open Questions](#6-open-questions)
- [7. Test Plan](#7-test-plan)
- [8. References](#8-references)

## Revision

| Rev | Date | Author | Description |
|:---:|:----------:|:---------------:|:----------------------|
| 0.1 | 2026&#8209;12&#8209;27 | Aseem&nbsp;Choudhary | Initial draft for community review |

## Scope

[PR #2366](https://github.com/sonic-net/SONiC/pull/2366) lets SONiC stream BMP from FRR `bgpd` to
external collectors, such as OpenBMP, pmacct, GoBMP or a Kafka pipeline, instead of only to the
on-box `openbmpd` at `127.0.0.1:5000`. Those sessions are plain TCP (RFC 7854). They cross the
management or data network in cleartext and carry the full routing table, including L3VPN routes,
with no authentication of either end.

This document adds TLS 1.3 with mutual certificate authentication to BMP sessions towards external
collectors, following the BMPS proposal in draft-hmntsharma-grow-bmp-over-tls. FRR's BMP module is
not changed: a new process in the BGP container, `bmp-tlsd`, relays each TLS-enabled BMP session
from `bgpd` on loopback to the collector over TLS.

The design covers:

- CONFIG_DB schema and YANG changes on top of the PR #2366 tables
- `bgpcfgd` and `frrcfgd` rendering changes
- A new process, `bmp-tlsd`, in the BGP container
- Operational state in STATE_DB
- CLI for configuration, state and counters
- Image build integration

This document does **not** cover the on-box `openbmpd` path (which stays on loopback, and whose data
leaves the switch through gNMI over TLS), station-initiated BMP sessions, TLS 1.3 external PSK,
OCSP, certificate enrollment, or gNMI/OpenConfig exposure.

## Definitions and Abbreviations

| Term | Definition |
|------|------------|
| **BMP** | BGP Monitoring Protocol, RFC 7854 |
| **BMPS** | BMP over TLS, as proposed in draft-hmntsharma-grow-bmp-over-tls |
| **Collector** | BMP monitoring station that receives BMP from the switch |
| **Target** | FRR's named group of BMP settings and collectors (`bmp targets <name>`), exposed by PR #2366 as `BMP_TARGET` |
| **Router-initiated session** | The switch opens the TCP connection to the collector (`bmp connect` in FRR) |
| **Station-initiated session** | The collector opens the TCP connection to the switch (`bmp listener` in FRR) |
| **`bmp-tlsd`** | New process in the BGP container that relays BMP from `bgpd` on loopback to collectors over TLS 1.3 |
| **Relay port** | Loopback port on which `bmp-tlsd` accepts one TLS-enabled collector's BMP session from `bgpd` |
| **SSL profile** | Named set of PEM files in `/etc/sonic/ssl-certs/<id>/` (`ca-bundle.pem`, `cert.pem`, `key.pem`), shared with syslog over TLS ([PR #2600](https://github.com/sonic-net/SONiC/pull/2600)) |
| **mTLS** | Mutual TLS: both sides present and verify certificates |
| **0-RTT** | TLS 1.3 early data sent before the handshake completes; not used for BMP |
| **SAN** | Subject Alternative Name: certificate extension listing the names and addresses it is valid for |
| **DNS-ID / IP-ID** | RFC 9525 identities: a DNS name or an IP address, matched against the SAN |
| **SNI** | Server Name Indication: the server name the client sends in the TLS ClientHello |
| **CRL** | Certificate Revocation List published and signed by a CA |
| **CDP** | CRL Distribution Point: certificate extension with the URL of the issuer's CRL |
| **Management VRF** | Separate routing table (`mgmt`) for the management port `eth0` |
| **GCU** | Generic Config Updater (`config apply-patch`) |

---

## 1. Introduction

### 1.1 Feature Overview

With PR #2366, an operator configures BMP targets and their collectors in CONFIG_DB, and
`bgpcfgd`/`frrcfgd` render them into FRR's `bmp connect` commands. FRR's BMP module has no TLS
support, so every collector session is plain TCP.

This enhancement adds:

1. **`transport=tls`** on a `BMP_TARGET_COLLECTOR` row, with `tcp` as the default
2. **TLS settings for each collector:** SSL profile, expected collector identity, SNI and VRF
3. **Global TLS settings** in a new `BMP_TLS|global` row: default SSL profile and revocation policy
4. **`bmp-tlsd`**, which accepts the collector's BMP session from `bgpd` on a loopback relay port and
   carries it to the collector over TLS 1.3 with mTLS
5. **CRL revocation checking** and collector identity checks
6. **Operational state** for each TLS collector in STATE_DB, and `show bmp tls` commands

TCP collectors and the on-box `openbmpd` collector are not changed.

#### 1.1.1 External Collectors

A collector must accept BMPS to use `transport=tls`. Collectors that only accept plain BMP keep
using `transport=tcp`, or can be put behind a TLS-terminating proxy on the collector side.

| Collector | Plain BMP | BMPS |
|-----------|-----------|------|
| [GoBMP](https://github.com/sbezverk/gobmp) (upstream) | Yes, `--source-port` (default 5000) | No. Its TLS options protect the connection to Kafka or NATS, not BMP |
| [GoBMP fork](https://github.com/asadarafat/gobmp) referenced in the BMPS draft | Yes | Yes: `--tls-port`, `--tls-cert`, `--tls-key`, and `--tls-ca` to verify the switch's client certificate |
| OpenBMP, pmacct | Yes | Not assessed; check each release, or use a TLS-terminating proxy |

### 1.2 Requirements

#### 1.2.1 Functional

| ID | Requirement | Source |
|----|-------------|--------|
| F&#8209;1 | Carry BMP to a collector over TLS 1.3 when its row has `transport=tls`; refuse earlier TLS versions and never send 0-RTT data | BMPS draft §3.2 |
| F&#8209;2 | Mutual certificate authentication, with the switch's certificate and key from an SSL profile | BMPS draft §3.2 |
| F&#8209;3 | Validate the collector's certificate chain, check revocation with CRLs, and verify the collector identity (DNS-ID or IP-ID, no CN fallback) | RFC 5280, RFC 9525 |
| F&#8209;4 | Never send BMP for a TLS collector in cleartext, and never fall back to plain BMP after a TLS failure | BMPS draft review |
| F&#8209;5 | The BMP session over TLS behaves as RFC 7854 requires: Initiation message first, then Peer Up and route dump; Termination before close | RFC 7854 §4.3, §4.5 |
| F&#8209;6 | A TLS session failure ends the BMP session in `bgpd`, so `bgpd` reconnects with its configured retry timers and sends a full resync | RFC 7854 §3.3 |
| F&#8209;7 | Each collector has its own TLS session, settings and state; a failure towards one collector does not affect the others | BMPS draft review |
| F&#8209;8 | TCP and TLS collectors can coexist, including the same collector address on different ports, so operators can migrate without losing data | BMPS draft §3.1 |
| F&#8209;9 | Honor the management VRF and the collector's `source-interface` | SONiC operational |
| F&#8209;10 | Apply a rotated switch certificate to new TLS sessions without restarting `bgpd` | SONiC operational |
| F&#8209;11 | Report per-collector TLS state, failure reason and counters | SONiC operational |
| F&#8209;12 | Leave TCP collectors and the on-box `openbmpd` path unchanged | SONiC operational |
| F&#8209;13 | Accept relay connections only from `bgpd`'s user, from before the first relay listens and through restarts, so no other local process can send BMP under the switch's TLS identity or hold a relay | SONiC security |

#### 1.2.2 Necessary Constraints

| ID | Constraint |
|----|------------|
| C&#8209;1 | No changes to FRR's BMP module |
| C&#8209;2 | Private keys are never stored in CONFIG_DB; CONFIG_DB holds only the SSL profile id |
| C&#8209;3 | YANG enforces cross-table rules before configuration is accepted |
| C&#8209;4 | A collector's transport is set when the row is created; changing it means deleting and re-adding the collector, because a BMPS collector listens on a different port from its plain BMP port |
| C&#8209;5 | `bmp-tlsd` does not add buffering that hides backpressure from `bgpd`; FRR's `bmp mirror buffer-limit` and queueing remain the only places BMP data is held |

---

## 2. Design

### 2.1 Architecture Overview

```mermaid
sequenceDiagram
  participant Op as Operator
  participant DB as CONFIG_DB
  participant CFG as bgpcfgd / frrcfgd
  participant BGP as bgpd (BMP module)
  participant TD as bmp-tlsd
  participant COL as External collector
  participant SD as STATE_DB

  Op->>DB: BMP_TARGET_COLLECTOR row with transport=tls
  DB->>CFG: table update
  CFG->>BGP: bmp connect 127.0.0.1 port <relay_port>
  DB->>TD: table update (subscribe)
  TD->>TD: listen on 127.0.0.1:<relay_port>
  BGP->>TD: TCP connect on loopback
  TD->>COL: TCP connect, TLS 1.3 + mTLS
  TD->>TD: CRL and collector identity checked
  BGP->>TD: BMP Initiation, Peer Up, route dump, updates
  TD->>COL: same BMP stream over TLS
  TD->>SD: collector state, failure reason, counters
```

```
 BGP container (one per ASIC namespace)
+------------------------------------------------------------------+
|                                                                  |
|  bgpd (BMP module, unchanged)                                    |
|    target "prod"                                                 |
|      collector 192.0.2.10:5000  tcp ---------------------------------> plain BMP collector
|      collector 198.51.100.20:11019 tls                           |
|        rendered as: bmp connect 127.0.0.1 port 961               |
|              |                                                   |
|              | plain BMP on loopback                             |
|              v                                                   |
|  bmp-tlsd  127.0.0.1:961 ------ TLS 1.3, mTLS -------------------------> BMPS collector
|              |                                                   |   198.51.100.20:11019
|              +--> STATE_DB  BMP_TLS_COLLECTOR_STATE              |
+------------------------------------------------------------------+
```

`bgpd` sees each TLS collector as a plain collector on loopback. `bmp-tlsd` owns TLS, certificates,
identity checks and revocation. The design relies on one rule: **one loopback connection from
`bgpd` maps to exactly one TLS session to the collector, and they always go up and down together**
(see [Session Lifecycle](#25-session-lifecycle)). That keeps RFC 7854 behavior intact: `bgpd` sends
the Initiation message first on every new session, and any TLS failure makes `bgpd` reconnect and
resync.

`bmp-tlsd` never connects to a collector on its own; every attempt starts with a connection from
`bgpd`. FRR resets its retry timer to `min-retry` whenever its TCP connect succeeds, and a connect to
the loopback relay always succeeds. If `bmp-tlsd` only closed the loopback connection after a
collector failure, `bgpd` would retry every `min-retry` and never back off towards `max-retry`.

So after a collector-side failure, `bmp-tlsd` puts that collector into **hold-down**: it stops
listening on the relay port but keeps the port bound. A bound port with no listener refuses new
connections, so `bgpd`'s connects fail and FRR's own backoff applies again. The hold-down time
follows the same steps as FRR: it starts at the row's `min-retry`, grows by half after each
consecutive failure, is capped at `max-retry`, and resets once a TLS session stays up for at least
`min-retry`. Keeping the port bound also stops another process from taking it during hold-down.

### 2.2 Design Options

#### 2.2.1 Comparison

| | Option 1: Relay in BGP container (chosen) | Option 2: Native TLS in FRR `bgpd` | Option 3: stunnel | Option 4: IPsec or WireGuard |
|---|---|---|---|---|
| What it is | New `bmp-tlsd` process next to `bgpd`; `bgpd` connects to it on loopback | Add OpenSSL to FRR's BMP module, replacing its socket writes with TLS | Render an `stunnel.conf` with one client service per collector | Protect the path at the network layer; BMP stays plain TCP |
| FRR changes | None | Large: non-blocking TLS in the `pullwr` write path, upstream review | None | None |
| Session fate sharing with `bgpd` | Yes, by design | Native | Yes: closes the loopback connection when the TLS side fails, but cannot report why | Native |
| Identity check, CRL from CDPs | Yes | Must be built in FRR | Host and IP checks; CRL from local files only | Not TLS-based; per-tunnel keys |
| Per-collector state in STATE_DB | Yes | Needs new FRR to SONiC state path | Logs only | No |
| Management VRF | Yes | Yes | Through `ip vrf exec` wrappers | Yes |
| FIPS | Platform OpenSSL FIPS provider | Depends on FRR build | Platform OpenSSL | Platform dependent |
| Effort | Medium; can share TLS code with other SONiC TLS clients | Highest, and depends on FRR upstream acceptance | Lowest | No SONiC work, but no BMP-level identity |
| Fit | Chosen | Long-term option once BMPS is standardized | Interim or lab only | Out of scope; operators can already use it |

#### 2.2.2 Decision

**Decision:** Option 1. It meets every requirement without changing FRR, keeps RFC 7854 behavior
through fate sharing, and reports TLS state in STATE_DB. The configuration model in
[2.3](#23-data-model) does not depend on where TLS runs, so a later move to native TLS in FRR
(Option 2) would only change rendering, not configuration.

`bmp-tlsd` should share its TLS client code (OpenSSL 3 context setup, RFC 9525 identity check, CRL
cache, SSL profile reload) with other SONiC features that act as TLS clients, such as TACACS+ over
TLS and syslog over TLS, instead of creating another copy.

### 2.3 Data Model

#### 2.3.1 CONFIG_DB Tables

| Table | Key | New / Changed Fields |
|-------|-----|----------------------|
| `BMP_TARGET_COLLECTOR` | `<target>\|<ip>\|<port>` (from PR #2366) | New: `transport`, `tls_profile_id`, `server_id`, `sni`, `vrf`, `relay_port` |
| `BMP_TLS` | `global` | **New table**, see below |

#### 2.3.2 New BMP_TARGET_COLLECTOR Fields

| Field | Default | Description |
|-------|---------|-------------|
| `transport` | `tcp` | `tcp` or `tls`. Set when the collector is added (C-4) |
| `tls_profile_id` | `BMP_TLS\|global` profile | SSL profile for this collector |
| `server_id` | `ip:<ip>` | Expected collector identity: `dns:<name>` or `ip:<addr>`, matched against the collector certificate's SAN |
| `sni` | Name from `server_id`, if it is `dns:` | TLS SNI server name |
| `vrf` | `default` | `default` or `mgmt`; the VRF of the TLS connection |
| `relay_port` | Assigned by the CLI | Loopback port for this collector's relay; unique on the switch |

The key's `port` is the collector's BMPS port. BMP over TLS has no IANA-assigned port, and the
collector listens for BMPS on a different port from plain BMP, so there is no default.

The existing `source-interface` field keeps its meaning. For a TLS collector it selects the source
address of the TLS connection made by `bmp-tlsd`; it is not rendered into FRR, because `bgpd`
connects to loopback.

#### 2.3.3 BMP_TLS|global Fields

| Field | Default | Description |
|-------|---------|-------------|
| `tls_profile_id` | - | Default SSL profile in `/etc/sonic/ssl-certs/<id>/` |
| `revocation_mode` | `require` | `require` (reject if no valid CRL), `best-effort` (check if a CRL is available) or `disable` |
| `verify_server` | `true` | `false` skips identity and chain checks; for lab use only |
| `handshake_timeout` | 10 | Seconds to complete TCP connect and TLS handshake (1-60) |
| `session_resumption` | `true` | Use TLS 1.3 session tickets when reconnecting |
| `relay_port_range` | `960-1023` | Ports the CLI picks `relay_port` from; must be within 1-1023, the privileged ports (see below) |

Relay ports are privileged ports, which only root or a process with `CAP_NET_BIND_SERVICE` can
bind. An unprivileged local process therefore can never bind a relay port and pose as the relay to
receive `bgpd`'s BMP, whether `bmp-tlsd` is running, restarting or failed. Privileged ports are also
outside every ephemeral port range, so no local outgoing connection can be given one as its source
port.

This depends on `net.ipv4.ip_unprivileged_port_start` being at least 1024 in the namespace where
`bgpd` runs, which is the Linux default; some container runtimes lower it in namespaces they create.
The BGP container's start script checks it before `supervisord` starts any program and raises it to
1024 if it is lower. If it cannot, `bmp-tlsd` starts no relay and reports `relay_unprotected`.

#### 2.3.4 YANG Constraints

Additions to `sonic-bmp.yang`:

- `transport=tls` ⇒ `tls_profile_id` on the row, or `BMP_TLS|global` `tls_profile_id` is set
- `transport=tls` ⇒ `relay_port` is set and unique across all `BMP_TARGET_COLLECTOR` rows
- `relay_port_range` is within 1-1023
- `transport=tls` ⇒ the collector `ip` is not a loopback address
- `server_id` must start with `dns:` or `ip:`
- `tls_profile_id` uses the shared `ssl-profile-id` type from the syslog over TLS work, and is not `.`
  or `..`
- `vrf=mgmt` ⇒ management VRF is enabled

#### 2.3.5 Configuration Sample

```json
{
    "BMP_TLS": {
        "global": {
            "tls_profile_id": "bmp-tls",
            "revocation_mode": "require"
        }
    },
    "BMP_TARGET": {
        "prod": {
            "stats-interval": "60000"
        }
    },
    "BMP_TARGET_COLLECTOR": {
        "prod|192.0.2.10|5000": {
            "min-retry": "30000",
            "max-retry": "720000"
        },
        "prod|198.51.100.20|11019": {
            "transport": "tls",
            "server_id": "dns:bmp-collector-1.example.net",
            "vrf": "mgmt",
            "relay_port": "961",
            "min-retry": "30000",
            "max-retry": "720000"
        }
    },
    "BMP_TARGET_AFI_SAFI": {
        "prod|ipv4_unicast": {
            "adj-rib-in-pre": "true",
            "loc-rib": "true"
        }
    }
}
```

Rendered FRR configuration for target `prod`:

```
bmp targets prod
 bmp stats interval 60000
 bmp monitor ipv4 unicast pre-policy
 bmp monitor ipv4 unicast loc-rib
 bmp connect 192.0.2.10 port 5000 min-retry 30000 max-retry 720000
 bmp connect 127.0.0.1 port 961 min-retry 30000 max-retry 720000
```

#### 2.3.6 STATE_DB Tables

| Table | Key | Main Fields |
|-------|-----|-------------|
| `BMP_TLS_STATE` | `global` | `daemon_state`, `profile_state`, `client_cert_not_after`, `revocation_mode`, `crl_cached` |
| `BMP_TLS_RELAY` | `<relay_port>` | `owner` (`<target>\|<ip>\|<port>` of the collector), `state` (`reserved` or `active`). Written only by `bgpcfgd`/`frrcfgd`; see 2.4.2 |
| `BMP_TLS_COLLECTOR_STATE` | `<target>\|<ip>\|<port>` | `oper_state`, `failure_reason`, `last_error`, `holddown_until`, `tls_version`, `cipher`, `peer_subject`, `peer_cert_not_after`, `resumed`, `last_up`, `last_down`, counters |

`oper_state` is one of `idle` (no session from `bgpd`), `connecting`, `handshaking`, `up`,
`holddown` (relay port not listening after a collector failure; `holddown_until` gives the end time)
or `down`. `failure_reason` is one of `NONE`, `profile_missing`, `profile_incomplete`,
`connect_failed`, `handshake_failed`, `cert_verify_failed`, `identity_mismatch`, `revoked`,
`revocation_unknown`, `peer_closed`, `bgpd_closed`, `relay_unavailable`, `relay_unprotected`.

Counters: `handshakes`, `handshake_failures`, `resumptions`, `holddowns`, `bytes_tx`,
`bytes_rx_discarded`, `sessions_closed_by_peer`, `rejected_local` (relay connections refused
because they did not come from `bgpd`'s user).

`bmp-tlsd` clears its rows when it starts and when it stops.

### 2.4 Component Design

#### 2.4.1 CLI (`sonic-utilities`)

The commands below extend the collector commands from PR #2366; their final names follow that
PR's CLI once it is merged.

**Changed config commands**

| Command | Change |
|---------|--------|
| `config bmp collector add <target> <ip> <port> [...]` | New options: `--transport {tcp\|tls}`, `--tls-profile-id`, `--server-id`, `--sni`, `--vrf`, `--relay-port`. With `tls`, picks a free `relay_port` from `relay_port_range` if none is given, skipping ports still listed in `BMP_TLS_RELAY`, and checks that the SSL profile is complete |
| `config bmp collector update <target> <ip> <port> [...]` | Can change the TLS options, but rejects a change of `transport` (C-4) |

**New config commands**

| Command | Purpose |
|---------|---------|
| `config bmp tls profile <id>` | Default SSL profile; warns if the profile is not usable yet |
| `config bmp tls profile reload` | Reread profile files after a manual rotation |
| `config bmp tls revocation {require \| best-effort \| disable}` | CRL policy |
| `config bmp tls {handshake-timeout \| session-resumption \| verify-server \| relay-port-range} <value>` | Other global settings |

**New show and clear commands**

| Command | Purpose |
|---------|---------|
| `show bmp tls` | Daemon state, SSL profile, switch certificate expiry, revocation mode |
| `show bmp tls collectors` | Per-collector state, TLS version, cipher, collector identity, failure reason |
| `show bmp tls counters` | Per-collector counters |
| `sonic-clear bmp tls counters` | Reset counters |
| `sonic-clear bmp tls session <target> <ip> <port>` | Close one TLS session; `bgpd` reconnects and resyncs. Used to apply a rotated certificate to a long-lived session |

#### 2.4.2 `bgpcfgd` and `frrcfgd`

| Item | Behavior |
|------|----------|
| `transport=tcp` | Unchanged from PR #2366 |
| `transport=tls` | Render `bmp connect 127.0.0.1 port <relay_port> min-retry <min> max-retry <max>`, without `source-interface` |
| Row added or deleted | Add or remove the `bmp connect` line, as for TCP collectors |
| TLS field changed (`tls_profile_id`, `server_id`, `sni`, `vrf`, `source-interface`) | No FRR change; `bmp-tlsd` applies it to the next TLS session, and discards cached session tickets that were issued under the old `tls_profile_id`, `server_id` or `sni` |
| `relay_port` changed | Handled as removing the old relay port and adding the new one, in the order below; the session resets |

The FRR rendering for a TLS row never contains the collector's address, so a configuration error
cannot send that collector's BMP in cleartext (F-4).

**Relay port ownership.** `bmp-tlsd` and `bgpcfgd`/`frrcfgd` read CONFIG_DB independently. Without
ordering, deleting collector A and adding collector B on A's freed relay port could let
`bmp-tlsd` serve B on that port while FRR still has A's `bmp connect` line; if `bgpd` reconnected
A's target in that window, A's data would go to B's collector. `bgpcfgd`/`frrcfgd` are the only
components that know when FRR's configuration has changed, so they own the `BMP_TLS_RELAY` table in
STATE_DB and apply this order:

1. **Add:** write `BMP_TLS_RELAY|<relay_port>` with `owner=<collector key>` and `state=reserved`;
   wait until `bmp-tlsd` reports the relay listening in `BMP_TLS_COLLECTOR_STATE`, and confirm with
   `NETLINK_SOCK_DIAG` that the listening socket on `127.0.0.1:<relay_port>` belongs to
   `bmp-tlsd`'s user; only then add the `bmp connect` line and set `state=active`. There is no
   timeout fallback: until both checks pass, FRR has no `bmp connect` line for the collector, and
   its state shows `failure_reason=relay_unavailable`.
2. **Delete:** remove the `bmp connect` line from FRR; then delete `BMP_TLS_RELAY|<relay_port>`.
3. **Reuse:** a relay port is never written with a new `owner` while an entry with a different
   owner exists. A conflicting add waits until the earlier delete has completed.
4. **`bmp-tlsd` stops:** when `bmp-tlsd`'s `daemon_state` leaves `running`, remove the `bmp
   connect` lines of all TLS collectors and set their entries back to `reserved`. When it is running
   again, each collector goes through the Add checks before its line returns.

`bgpcfgd` rebuilds the table from the rendered configuration when the BGP container starts, so no
entry outlives the FRR configuration it describes.

#### 2.4.3 `bmp-tlsd`

**Role:** Process in the BGP container that relays BMP from `bgpd` on loopback to TLS collectors.

| Item | Definition |
|------|------------|
| Implementation | C++17, OpenSSL 3, libcurl (CRL fetch), swss-common (CONFIG_DB and STATE_DB) |
| Process management | `supervisord` program in the BGP container, started only when at least one collector has `transport=tls`; restarted automatically |
| Configuration | Subscribes to `BMP_TARGET_COLLECTOR` (TLS rows only) and `BMP_TLS`; changes apply without restart |
| Listeners | One listener on `127.0.0.1:<relay_port>` for each TLS collector; accepts one connection at a time and rejects others. A relay port is served only for the collector named as its `owner` in `BMP_TLS_RELAY`, and only while that collector's CONFIG_DB row still has the same `relay_port`; the listener closes when the entry is deleted or names a different owner (2.4.2) |
| Relay access control | On every accepted relay connection, before it is given the relay's single slot, `bmp-tlsd` looks up the user that owns the connecting socket with `NETLINK_SOCK_DIAG` (matching the exact address and port pair) and closes the connection immediately unless it is the `frr` user that `bgpd` runs as. A refused connection is counted in `rejected_local`, logged, and never blocks `bgpd` |
| Hold-down | After a collector-side failure (connect, handshake, certificate, identity, revocation, or a session that ends within `min-retry`), the relay port stays bound but stops listening for the hold-down time, so `bgpd`'s retries are refused and back off (2.1) |
| Outbound connection | Opened when `bgpd` connects to the relay port. Bound to the collector's VRF (`SO_BINDTODEVICE` for `mgmt`), source address from `source-interface` if set |
| TLS | TLS 1.3 only, no early data, mTLS with the SSL profile, SNI, RFC 9525 identity check against `server_id` (no CN fallback) |
| Revocation | CRLs fetched from the collector certificate's CDPs in the collector's VRF and cached in `/var/cache/bmp-tlsd/crl`; checked before any BMP data is sent. Each CRL is refreshed before its `nextUpdate`. On each refresh, open sessions are rechecked, and a session whose collector certificate is now revoked is closed. If refresh fails and a CRL passes `nextUpdate` without a valid replacement, then with `revocation_mode=require` every session that depends on that CRL is closed with `failure_reason=revocation_unknown` and enters hold-down, and new sessions are refused until a valid CRL is fetched; with `best-effort` the sessions stay up and a warning is logged |
| Certificate expiry | A session is closed when the collector's certificate reaches `notAfter` |
| Relay | Reads BMP from loopback only while the TLS side can accept more data, so backpressure reaches `bgpd` (C-5). Bytes from the collector are TLS records only; any BMP-level data received is discarded and counted, as `bgpd` does today |
| Session resumption | Tickets cached per collector and tagged with the SSL profile version and the collector's verification policy (`server_id`, `sni`, `verify_server`, `revocation_mode` and the trust anchors) that applied when they were issued. A ticket whose tags differ from the current settings is discarded, because a resumed TLS 1.3 session reuses the authentication of the original handshake on both sides: the switch certificate is not sent again, and OpenSSL restores the earlier verification result instead of verifying again. A ticket is used only until the earlier of its `ticket_lifetime` and the switch certificate's `notAfter`. Before relaying on a resumed session, `bmp-tlsd` also checks the collector certificate saved with the session against the current `server_id` and the current CRL, and closes the session if either check fails |
| Certificate rotation | Profile files reloaded when they change or on `config bmp tls profile reload`; each reload creates a new TLS context and a new profile version. Cached tickets of every collector using that profile are discarded, and tickets that open sessions on the old profile receive later are not stored. New sessions use the new certificate with a full handshake; existing sessions continue |
| Logging | Syslog, one line per state change with the failure reason |
| Hardening | Runs as a non-root user with read access to the SSL profile; only `CAP_NET_RAW` for VRF binding and `CAP_NET_BIND_SERVICE` for the privileged relay ports |

#### 2.4.4 Image Build and Container (`sonic-buildimage`)

- `src/sonic-bmp-tlsd` with `rules/sonic-bmp-tlsd.mk` builds the `bmp-tlsd` Debian package, installed
  in `docker-fpm-frr`.
- `supervisord.conf.j2` gets a `bmp-tlsd` program, started by `frrcfgd`/`bgpcfgd` when a TLS
  collector exists.
- The BGP container mounts `/etc/sonic/ssl-certs` read-only.
- The BGP container's start script installs, before `supervisord` starts any program, a firewall
  rule in the namespace where `bgpd` runs that rejects connections to `127.0.0.1` on
  `relay_port_range` from any user other than `frr`:
  `iptables -A OUTPUT -o lo -p tcp -d 127.0.0.1 --dport <range> -m owner ! --uid-owner frr -j REJECT`.
  The rule does not depend on `bmp-tlsd`, so it also applies while `bmp-tlsd` starts or restarts,
  and is updated when `relay_port_range` changes. It backs up the check in `bmp-tlsd` (2.4.3).

#### 2.4.5 Serviceability and Debugging

**show techsupport (`generate_dump`)**

| Item | Content |
|------|---------|
| `show bmp tls`, `show bmp tls collectors`, `show bmp tls counters` | State at collection time, for each ASIC namespace |
| SSL profile summary | Subject, issuer, SAN and validity of `cert.pem` and the CA bundle; no key material |
| CRL cache listing | Issuer, `thisUpdate` and `nextUpdate` of each cached CRL |
| Private key exclusion | `/etc/sonic/ssl-certs/*/key.pem` not collected |

**Debugging a collector that receives no data**

1. `show bmp tls collectors`: `oper_state` and `failure_reason` show whether the problem is the
   connection, handshake, certificate, identity, revocation or SSL profile.
2. `oper_state=holddown`: the last attempt failed for the reason in `failure_reason`, and the relay
   refuses `bgpd` until `holddown_until`.
3. `oper_state=idle`: `bgpd` is not connected to the relay. Check `show bmp` in `vtysh` for the
   `127.0.0.1:<relay_port>` collector and its retry timer.
4. `oper_state=up` but the collector sees nothing usable: compare `bytes_tx` over time, and check
   the collector's own logs for sysName mapping or authorization rejects.

### 2.5 Session Lifecycle

#### 2.5.1 Establishment

1. `bgpd` connects to `127.0.0.1:<relay_port>`. `bmp-tlsd` accepts the connection but does not read
   from it yet; `bgpd`'s Initiation message waits in the socket buffer.
2. `bmp-tlsd` opens TCP to the collector in its VRF, within `handshake_timeout`.
3. TLS 1.3 handshake as client, with mTLS, then chain, revocation and identity checks.
4. On success, `bmp-tlsd` starts relaying. The first bytes the collector receives are `bgpd`'s
   Initiation message, followed by Peer Up messages and the route dump.
5. On failure, `bmp-tlsd` closes the loopback connection, records `failure_reason`, and puts the
   collector into hold-down. `bgpd`'s retries are refused until the hold-down ends, so both
   `bgpd` and `bmp-tlsd` back off from `min-retry` towards `max-retry`.

#### 2.5.2 Termination

| Event | Action |
|-------|--------|
| `bgpd` closes the loopback connection (collector removed, BGP restart) | `bmp-tlsd` relays any remaining bytes, including a Termination message if `bgpd` sent one, sends TLS `close_notify` and closes TCP |
| Collector closes, or TLS or TCP error | `bmp-tlsd` closes the loopback connection; `bgpd` treats it as a lost session and reconnects with full resync. If the session lasted less than `min-retry`, the collector also enters hold-down |
| Collector certificate revoked or expired during the session | As above, with `failure_reason=revoked` or `cert_verify_failed` |
| `bmp-tlsd` restarts | All loopback connections drop; `bgpd` reconnects every TLS collector after `min-retry` |

#### 2.5.3 Migration from TCP to TLS

Because the collector key includes the port, the TCP and TLS sessions to the same collector can run
side by side:

1. Enable BMPS on the collector, on a new port.
2. Add a second collector row with the new port and `transport=tls`.
3. Wait until the collector reports a complete sync on the TLS session.
4. Delete the TCP row.

During step 3 the collector receives the same data twice and must keep the two sessions apart,
using the session or source port. Moving from TLS back to TCP is the same procedure in reverse, and
always needs an explicit operator action (F-4).

### 2.6 Configuration Flows

#### 2.6.1 Add a TLS Collector

```
Operator → install SSL profile in /etc/sonic/ssl-certs/<id>/
         → config bmp tls profile <id>
         → config bmp collector add prod 198.51.100.20 11019 --transport tls --server-id dns:...
             (CLI checks the profile is complete and assigns relay_port 961)
         → frrcfgd writes BMP_TLS_RELAY|961 owner=prod|198.51.100.20|11019 state=reserved
         → bmp-tlsd starts listening on 127.0.0.1:961 and reports it in STATE_DB
         → frrcfgd adds: bmp connect 127.0.0.1 port 961 ...; sets state=active
         → bgpd connects; bmp-tlsd brings up TLS to the collector
         → collector receives Initiation, Peer Up, route dump
```

Because `frrcfgd` waits for `bmp-tlsd`'s own listener before adding the `bmp connect` line,
`bgpd`'s first connect normally succeeds. If the relay never comes up, the line is never added, so
`bgpd` cannot connect to a listener that `bmp-tlsd` does not own.

#### 2.6.2 Collector Failure

```
Collector unreachable or certificate rejected
         → bmp-tlsd records failure_reason, closes the loopback connection
         → relay port enters hold-down: bound, not listening
         → bgpd's retries are refused, so FRR backs off from min-retry towards max-retry
         → hold-down ends; the next bgpd retry reaches the relay
         → other collectors are not affected
         → nothing is ever sent to the collector without TLS
```

#### 2.6.3 Certificate Rotation

```
Operator or Certz replaces cert.pem / key.pem in the SSL profile
         → config bmp tls profile reload (or file change detected)
         → cached session tickets from the old profile are discarded
         → new TLS sessions do a full handshake and present the new certificate
         → existing sessions continue; sonic-clear bmp tls session moves one now
```

---

## 3. Multi-ASIC, Warm/Fast Reboot and Config Reload

- **Multi-ASIC:** each BGP container runs its own `bgpd` and `bmp-tlsd` in its namespace, and reads
  its namespace's CONFIG_DB. `relay_port` only needs to be unique within a namespace, but the CLI
  keeps it unique on the switch to keep debugging simple. The management VRF is only reachable from
  the host namespace (see [Limitations](#5-limitations-and-non-goals)).
- **Config reload:** the BGP container restarts; `bmp-tlsd` starts again with it, and all BMP
  sessions reset and resync, as they do today for TCP collectors.
- **Warm and fast reboot:** BMP sessions are not preserved today, for TCP or TLS. `bgpd`
  reconnects after the reboot, and the TLS handshake adds a small delay before the route dump. No
  data-plane impact.
- **BGP container restart:** `bgpd` and `bmp-tlsd` restart together; collectors see a new session.
- **Memory:** nothing runs while no collector uses TLS. When enabled, about 2-4 MB plus one TLS
  connection and a bounded relay buffer per collector.

---

## 4. Security Considerations

- **Loopback hop:** BMP is in cleartext between `bgpd` and `bmp-tlsd`, inside the BGP container's
  network namespace. On single-ASIC systems the BGP container shares the host network namespace,
  so without protection another local process could connect to a relay port, send BMP that
  `bmp-tlsd` forwards under the switch's TLS identity, or hold the relay so `bgpd` cannot connect.
  Two independent controls prevent this (F-13): `bmp-tlsd` accepts a relay connection only if the
  connecting socket belongs to the `frr` user (2.4.3), and a firewall rule installed before any
  relay listens rejects connections to the relay ports from other users (2.4.4).
- **Relay port impersonation:** a local process that bound a relay port could receive `bgpd`'s BMP
  in cleartext. Three controls prevent it: relay ports are privileged, so unprivileged processes
  cannot bind them at any time, including while `bmp-tlsd` restarts (2.3.3); `frrcfgd` adds a `bmp
  connect` line only after confirming that `bmp-tlsd` owns the listening socket; and it removes the
  lines while `bmp-tlsd` is not running (2.4.2). A process that runs as root is outside this threat
  model, as it can already read the switch's private key.
- **No fallback:** a TLS collector's address never appears in FRR configuration, and `bmp-tlsd` has
  no plaintext path to collectors.
- **Private keys:** stay in the SSL profile directory, readable only by `bmp-tlsd`'s group; never in
  CONFIG_DB or techsupport.
- **Revocation:** `require` is the default, so a missing or expired CRL keeps the session down,
  including a session that is already up when its CRL passes `nextUpdate` without a replacement. Operators who
  cannot publish CRLs reachable from the switch must choose `best-effort` or `disable` explicitly.
- **Long-lived sessions:** BMP sessions can last months. Revoked or expired collector certificates
  end the session (2.4.3), and a rotated switch certificate can be applied with
  `sonic-clear bmp tls session`.
- **Session resumption and rotation:** a resumed TLS 1.3 session carries the identity of the
  original handshake. Discarding tickets on every profile change (2.4.3) ensures a rotated or
  replaced switch certificate is always presented on the next session.
- **Collector authorization:** the collector decides which switch certificates it accepts and how
  they map to the BMP Initiation sysName; this is collector configuration, not part of this design.

---

## 5. Limitations and Non-Goals

| Item | Notes |
|------|-------|
| Station-initiated sessions (`bmp listener`) | Not supported. PR #2366 does not expose `bmp listener`. Would need `bmp-tlsd` to act as TLS server; future work |
| TLS 1.3 external PSK, raw public keys | Not supported; under discussion in the BMPS draft |
| OCSP and OCSP stapling | Future work; CRL only |
| Cipher suite and group configuration | Future work; OpenSSL TLS 1.3 defaults, or the FIPS provider's set |
| Native TLS in FRR | Not in scope; possible later without changing configuration (2.2.2) |
| Collector by hostname | Not supported; the PR #2366 key takes an IP address. Use `server_id dns:<name>` for the identity check |
| Management VRF on multi-ASIC | Not reachable from ASIC namespaces, as for TCP collectors |
| On-box `openbmpd` collector over TLS | Not needed: it is on loopback, and its data leaves the switch through gNMI over TLS |
| gNMI / OpenConfig configuration | Future work; no OpenConfig BMP TLS model exists |
| BMPS draft changes | The draft is an individual submission and may change; this design follows -02 with the clarifications in section 1.2 |

---

## 6. Open Questions

| # | Question | Proposed answer |
|---|----------|-----------------|
| 1 | Should `bmp-tlsd` run in the BGP container or as a host service per namespace? | BGP container: shares the namespace and lifecycle of `bgpd`. Cost: the SSL profile directory is mounted into the container |
| 2 | Should `relay_port` be visible in CONFIG_DB, or derived internally? | Visible: rendering by `bgpcfgd`/`frrcfgd` and listening by `bmp-tlsd` stay consistent without shared state, and it is easy to debug |
| 3 | How to avoid the startup race where `bgpd` connects before `bmp-tlsd` listens? | Resolved by the relay port ownership order in 2.4.2: `frrcfgd` adds the `bmp connect` line only after `bmp-tlsd` is listening and owns the relay socket |
| 4 | How to stop a local process from binding a relay port and receiving `bgpd`'s BMP? | Resolved: relay ports are privileged (2.3.3), and `frrcfgd` checks listener ownership and removes TLS collectors' `bmp connect` lines while `bmp-tlsd` is down (2.4.2) |
| 5 | Share the TLS client code with TACACS+ over TLS and syslog over TLS? | Yes, as a small common library in `sonic-buildimage` |

---

## 7. Test Plan

### 7.1 Unit Tests

| Component | Coverage |
|-----------|----------|
| `bmp-tlsd` | Relay behavior, fate sharing in both directions, backpressure, configuration updates, TLS policy, identity checks, CRL handling, STATE_DB cleanup; ASan/UBSan |
| YANG | Valid and invalid TLS collector configurations, `relay_port` uniqueness, profile rules |
| `bgpcfgd` / `frrcfgd` | Rendering of TLS rows as loopback collectors, no collector address in FRR config, updates and deletes |
| CLI | Option validation, `relay_port` assignment, transport-change rejection, show and clear |

### 7.2 System Tests (sonic-mgmt `tests/bmp/tls/`)

A BMPS test collector runs on the PTF host, with a generated test PKI and a CRL server. Interop is
tested against the GoBMP fork that supports BMPS (`--tls-port` with `--tls-ca`, so the switch's
client certificate is verified), and upstream GoBMP is used as the plain BMP collector in the
mixed-collector and migration tests.

| Area | Expected Result |
|------|-----------------|
| Basic | Collector receives Initiation first, then Peer Up and route dump, over TLS 1.3 with the switch certificate |
| Wire capture | Only TLS towards the TLS collector; no plain BMP to its address on any port |
| Bad collector certificates | Revoked, wrong name, CN only, expired, untrusted and TLS 1.2-only collectors rejected with the right `failure_reason` |
| Untrusted switch certificate | Collector rejects; `bgpd` retries with backoff |
| Revocation modes | `require` refuses without a CRL; `best-effort` and `disable` accept |
| Revocation during a session | Session closed after the CRL refresh |
| CRL server unreachable past `nextUpdate` | With `require`, sessions that depend on the expired CRL close with `revocation_unknown` and stay down until a valid CRL is fetched; with `best-effort`, they stay up and a warning is logged |
| `server_id` changed with resumption enabled | Cached tickets are discarded; the reconnect does a full handshake and a collector that doesn't match the new `server_id` is rejected with `identity_mismatch` |
| Collector restart | `bgpd` reconnects and resyncs |
| Collector down for a long time | Relay enters hold-down; `bgpd` and `bmp-tlsd` retry intervals grow from `min-retry` to `max-retry` instead of repeating every `min-retry` |
| Relay ports | An unprivileged process cannot bind a relay port, with `bmp-tlsd` running, stopped or restarting. If a relay port is already held by another process, `frrcfgd` does not add the `bmp connect` line and the collector shows `relay_unavailable`. While `bmp-tlsd` is stopped, FRR has no `bmp connect` lines for TLS collectors |
| Unprivileged port start | With `ip_unprivileged_port_start` lowered in `bgpd`'s namespace, the start script raises it to 1024; if it cannot, no relay starts and `relay_unprotected` is reported |
| Relay access control | A process running as another user cannot connect to a relay port, with `bmp-tlsd` running, stopped or restarting; `bgpd`'s session is not affected, and `rejected_local` counts refusals that reach `bmp-tlsd` |
| Relay port reuse | Delete collector A and add collector B with A's relay port in one GCU patch: B's relay listens only after A's `bmp connect` line is gone from FRR, and A's target never reaches B's collector |
| Certificate rotation with resumption enabled | After `config bmp tls profile reload` and `sonic-clear bmp tls session`, the reconnect does a full handshake and the collector sees the new switch certificate |
| Mixed collectors | TCP and TLS collectors in the same target both receive data; a TLS failure does not affect the TCP collector |
| Migration | TCP and TLS rows for the same collector coexist; deleting the TCP row leaves TLS running |
| Management VRF, source interface | TLS session uses the configured VRF and source address |
| Scale | Full route dump at high route scale over TLS; CPU and memory of `bmp-tlsd` recorded |
| Config reload, container restart, warm reboot | TLS collectors come back and resync |
| Multi-ASIC | Each namespace's collectors work independently |

---

## 8. References

- [RFC 7854](https://www.rfc-editor.org/rfc/rfc7854): BGP Monitoring Protocol (BMP)
- [draft-hmntsharma-grow-bmp-over-tls-02](https://datatracker.ietf.org/doc/draft-hmntsharma-grow-bmp-over-tls/02/): BMPS, Transport Layer Security for BMP
- [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846): TLS 1.3
- [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325): Recommendations for Secure Use of TLS and DTLS
- [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525): Service Identity in TLS
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280): X.509 certificate and CRL profile
- [SONiC BMP HLD](https://github.com/sonic-net/SONiC/blob/master/doc/bmp/bmp.md)
- [sonic-net/SONiC PR #2366](https://github.com/sonic-net/SONiC/pull/2366): BMP external collector support
- [sonic-net/sonic-buildimage PR #24965](https://github.com/sonic-net/sonic-buildimage/pull/24965): BMP external collector implementation
- [sonic-net/SONiC PR #2600](https://github.com/sonic-net/SONiC/pull/2600): syslog over TLS and SSL profiles
- [FRR BMP documentation](https://docs.frrouting.org/en/latest/bmp.html)
- [GoBMP](https://github.com/sbezverk/gobmp): BMP collector in Go, publishing to Kafka, NATS or files
- [GoBMP fork with BMPS](https://github.com/asadarafat/gobmp): adds BMP over TLS per the BMPS draft
