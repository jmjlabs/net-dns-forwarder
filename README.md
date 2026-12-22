# net-dns-forwarder

Dual-stack UDP and TCP caching DNS forwarding proxy and policy sinkhole server in Go 1.27 featuring real-time RFC 1035 record TTL decay, negative `NXDOMAIN` caching, singleflight upstream query coalescing, multi-upstream failover, split-horizon local overrides, and a Go WebAssembly playground.

## System Intention & Functional Specification

`net-dns-forwarder` sits on a local network or container bridge as a fast caching DNS gateway enforcing split-horizon routing and domain blocklists ahead of upstream recursive resolvers:

- **Dual-Stack UDP & TCP RFC 1035 Listeners:** Serves concurrent UDP datagrams (enforcing the 512-byte RFC 1035 ceiling by setting `TC=1` on oversized packets) alongside 2-byte length-prefixed TCP connections on port `5353` (or `53`).
- **TTL-Decaying Bounded LRU Cache:** Caches `NOERROR` responses for the minimum resource-record TTL across sections and negative `NXDOMAIN` responses for a bounded negative TTL, dynamically subtracting elapsed seconds from every returned record's `TTL` field on cache hits.
- **Domain Sinkhole & Split-Horizon Overrides:** Evaluates exact and subdomain suffix blocklists (answering with `NXDOMAIN` or `0.0.0.0` / `::` zero-IP sinkholes) and resolves configured internal hostnames (`domain=ip`) locally without leaking private DNS queries upstream.
- **Singleflight Coalescing & Upstream Failover:** Deduplicates concurrent identical cache-miss bursts into a single outbound upstream transaction with a fresh cryptographic random Transaction ID, failing over across secondary upstream resolvers on timeout.

## Architecture & Data Flow

```text
  DNS Stub Client (UDP / TCP)
               |
               v
 +--------------------------------------------------------+
 |                   net-dns-forwarder                    |
 |                                                        |
 |  +--------------------+     +-----------------------+  |
 |  | 1. Domain Sinkhole |---->| NXDOMAIN or 0.0.0.0/::|  |
 |  +---------+----------+     +-----------------------+  |
 |            |                                           |
 |            v                                           |
 |  +--------------------+     +-----------------------+  |
 |  | 2. Split-Horizon   |---->| Local Private A/AAAA  |  |
 |  +---------+----------+     +-----------------------+  |
 |            |                                           |
 |            v                                           |
 |  +--------------------+     +-----------------------+  |
 |  | 3. LRU DNS Cache   |---->| Dynamic TTL Countdown |  |
 |  +---------+----------+     +-----------------------+  |
 |            | (MISS)                                    |
 |            v                                           |
 |  +--------------------+     +-----------------------+  |
 |  | 4. Singleflight    |---->| Upstream Pool Failover|  |
 |  |    Coalescer       |     | (1.1.1.1 -> 8.8.8.8)  |  |
 |  +--------------------+     +-----------------------+  |
 +--------------------------------------------------------+
```

## Module Responsibilities

| Module / File | Responsibility |
| :--- | :--- |
| `cmd/net-dns-forwarder/main.go` | CLI flag parsing (`-udp-addr`, `-tcp-addr`, `-upstreams`, `-blocklist`, `-sinkhole`, `-hosts`, `-demo`), structured logging, and graceful drain. |
| `internal/dnswire/codec.go` | Zero-dependency RFC 1035 binary wire serializer and parser with label pointer compression and loop protection. |
| `internal/cache/dnscache.go` | Thread-safe bounded LRU cache computing minimum record TTLs, negative `NXDOMAIN` TTLs, and elapsed-time TTL decay on `Get`. |
| `internal/forwarder/server.go` | UDP/TCP listeners, `TC=1` 512-byte truncation signaling, sinkhole & split-horizon filters, singleflight request coalescing, and upstream failover. |
| `internal/demo/demo.go` | Virtual-clock DNS forwarder and policy engine powering `make demo` and the Go WebAssembly browser UI. |
| `cmd/wasm-demo/main.go` | `GOOS=js GOARCH=wasm` bridge exporting interactive TTL-decay, sinkhole, and failover testing to `web/`. |
| `internal/forwarder/server_test.go` | Virtual-clock TTL countdown tests, 8-goroutine singleflight coalescing verification, sinkhole/override tests, and live UDP+TCP socket tests. |

## Design Decisions & Trade-offs

- **Dynamic TTL Countdown on Cache Hits:** Returning static initial TTLs from a forwarder cache causes downstream stub resolvers to hold records far past the authoritative expiration instant. `Cache.Get` computes `now.Sub(storedAt)` via an injectable `Clock` and decrements every cached RR's `TTL` before rewriting the caller's Transaction ID.
- **Singleflight Stampede Protection:** When a popular internal service record expires under heavy microservice load, dozens of concurrent queries arrive simultaneously. Coalescing in-flight `(name, qtype, qclass)` misses onto a shared broadcast channel prevents upstream thundering-herd spikes and UDP socket exhaustion.
- **Outbound TXID Re-Randomization:** Rather than forwarding a stub client's predictable `Header.ID` verbatim to public upstreams, `queryUpstreams` generates a fresh `crypto/rand` 16-bit ID upstream and restores the client's original ID on the reply.

## Time & Space Complexity

*Note: Complexity assumes $B$ configured blocklist suffixes, LRU cache capacity $K$, $U$ upstream resolvers, and packet size $P$.*

| Operation | Time Complexity | Space Complexity |
| :--- | :--- | :--- |
| Split-Horizon Override Lookup | $O(1)$ hash lookup | $O(H)$ for $H$ local host entries |
| Blocklist Suffix Check | $O(B)$ | $O(B)$ |
| LRU Cache `Get` + TTL Decay ($R$ RRs) | $O(R)$ record clone | $O(K \cdot R)$ bounded cache entries |
| Coalesced Upstream Forward | $O(U)$ worst-case failover hops | $O(F)$ active singleflight keys |

## Edge Cases Handled

- **Truncated Upstream Replies (`TC=1`):** Skips caching partial `TC=1` frames and automatically retries the upstream query over TCP before returning the complete record set.
- **Oversized Downstream UDP Replies (`> 512` bytes):** Emits a clean `TC=1` header over UDP so RFC-compliant stub clients immediately re-query the forwarder's TCP listener.
- **Split-Horizon IPv4 vs. IPv6 Mismatch:** When `vault.internal` is mapped to an IPv4 address (`10.24.0.10`), `AAAA` queries do not return malformed 4-byte `AAAA` records.
- **Zero-TTL Records:** Upstream answers carrying `TTL=0` are served to the requesting client without persisting in the shared LRU cache.

## Usage & Verification Commands

```bash
# Run formatting check, static analysis, and race-detector test suite
make lint
make test

# Run self-contained local CLI caching, TTL-decay & sinkhole walkthrough
make demo

# Build standalone binary and static GitHub Pages WASM playground (./dist)
make build
make build-pages

# Run UDP + TCP caching DNS forwarder on port 5353 with sinkhole & internal host override
./bin/net-dns-forwarder \
  -udp-addr :5353 \
  -tcp-addr :5353 \
  -upstreams "1.1.1.1:53,8.8.8.8:53" \
  -blocklist "ads.example.com,telemetry.invalid" \
  -sinkhole zero-ip \
  -hosts "vault.internal=10.24.0.10"

# Query via dig
dig @127.0.0.1 -p 5353 vault.internal A
```

## Key Engineering Learnings

- **Authoritative (`AA`) Bit Clearing on Cached Replies:** Per RFC 1035, a caching forwarder is not authoritative for cached upstream zones; clearing `Header.AA = false` and setting `Header.RA = true` on cache hits preserves accurate diagnostic semantics for `dig` and stub resolvers.
- **Decoupling Upstream TXID from Downstream TXID:** Under singleflight coalescing, 8 concurrent clients waiting on the same upstream miss each carry a different client Transaction ID; cloning the upstream response per waiter and stamping each client's `req.Header.ID` prevents client drops.
