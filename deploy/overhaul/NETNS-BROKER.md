# P-1 per-session netns broker (opt-in)

This is a containment runtime, not an authorization to expand scope. It is disabled unless
`ARTEX_FLEET_SANDBOX=1` and `ARTEX_NETNS_BROKER=1`. With the sandbox flag off, the legacy execution
path is retained. With the sandbox flag on and the broker off, commands are netless.

## Host prerequisites

The broker must run where it can create network namespaces and veths (Linux, `CAP_SYS_ADMIN` and
`CAP_NET_ADMIN`, or an equivalent narrowly scoped privileged helper). The Go process uses `sudo -n`
for the network and capture operations; configure only the exact required commands for the ARTEX
account. Do not run the broker with a broad passwordless root shell. The container's ordinary
`cap_drop: [ALL]` / `no-new-privileges` posture is intentionally insufficient; do not weaken it
without a reviewed deployment profile.

Runtime tools: bubblewrap >=0.12.0 at `/usr/bin/bwrap`, `iproute2`, `nftables`, `iptables-nft`,
`socat`, `tcpdump`, and `sudo`. The Dockerfile installs these tools, but installing them does not
grant the required network capabilities.

Required environment:

- `ARTEX_SCOPE_OWNER`: durable owner identifier for the explicit environment scope.
- `ARTEX_NETNS_GATEWAY`: owned gateway IP (the Range-A prototype uses `192.168.50.60`).
- `ARTEX_NETNS_HOST_INTERFACE`: host interface toward that gateway (normally `eth0`).
- `ARTEX_NETNS_SCOPE`: comma/space-separated owned **public IPv4** addresses or CIDRs, with /24
  minimum IPv4 prefix. Empty, private/rack, loopback, link-local, CGNAT, multicast, and broad
  scopes refuse. IPv6 broker rules are deliberately not enabled yet; IPv6 input refuses closed.
- `ARTEX_NETNS_SUBNET`: IPv4 /16–/26 pool for per-session /30s (default `10.99.64.0/18`). It must
  not overlap another routed ARTEX pool.
- `ARTEX_NETNS_MTU`: session veth MTU, 576–1500 (default `1280`). The conservative default avoids
  DAITA/Udp2Tcp PMTU blackholes observed with a 1500-byte veth; do not raise it without a path measurement.
- `ARTEX_NETNS_PROXY_BINARY`: absolute path to the per-session recording proxy (default
  `/usr/libexec/artex-netns-proxy`). Build/install it with `deploy/overhaul/install-netns-proxy.sh`.
  The broker starts it after joining the session netns; it is never a host-side upstream service.
- `ARTEX_NETNS_CAPTURE_DIR`: absolute, private directory for pcaps and relay/capture logs.
- `ARTEX_DAITA_ATTESTATION_FILE`: fresh JSON attestation, no more than 120 seconds old for broker
  creation. Raw admission is stricter (15 seconds) and requires the connected/interface fields:
  `{"connected":true,"mullvad_interface":"wg0-mullvad","daita":true,"lockdown":true,"exit_ip":"...","checked_at":<unix-seconds>}`.
  This file must be produced by a trusted daemon-status check. `mullvad_exit_ip` alone is not DAITA
  proof. The deployment preflight separately compares the live Mullvad echo exit with the proof.
- Optional `ARTEX_NETNS_DNS`: an explicitly approved DNS IP; only TCP/UDP port 53 to that address
  is added. No DNS exception is created by default.

The gateway must have a return route for each allocated session /30, an ARTEX-specific default-deny
forward table, and masquerade only onto its Mullvad interface. It must drop any session packet whose
output is not the Mullvad interface or whose destination is outside the exact session scope. The
prototype gateway is torrentbox LXC 120 on pve30; its live status must show `Connected`, `DAITA`,
`Lockdown Mode`, and `wg0-mullvad`. The mainbox rules are not a substitute for this remote policy.

For `default` commands, HTTP(S) and ALL_PROXY variables are always set to the per-session recording
proxy on the guest address. The proxy runs in the same netns and applies the strict scope gate before
its own direct upstream dial, so recording does not reintroduce a host-NIC path. Its per-session CA is
bound into clients and installed as the only CA environment override. Caller-supplied proxy and
`NO_PROXY` exceptions are discarded; only `127.0.0.1,localhost` remains for future in-netns RPC.
Strict custom HTTP receives the guest proxy through its session controller, never the manager-global
proxy. The reviewed `native-http` recipe profile instead removes all proxy/session-CA variables and
uses the client's own TLS/HTTP2 stack directly in the scoped netns, without CAP_NET_RAW. It requires
the same fresh 15-second connected/DAITA/lockdown admission and closes the session on loss; recording
is the veth pcap plus the client's `SSLKEYLOGFILE` in the session scratch directory.
Raw tools use the scoped netns route and are recorded by the veth pcap. `static` recipes never join
the session netns. `net-scan` requests CAP_NET_RAW only inside that netns. It uses the dedicated
`/usr/libexec/artex-bwrap-netns` attachment, never the host-network path; `default` and `static`
continue to use `/usr/bin/bwrap` without raw capability.

## Reviewed netns-only raw profile

`apparmor/artex-bwrap-netns` defines a separate `artex_bwrap_netns` setup profile and stacked
`artex_netns_raw` child. The child permits only `capability net_raw`; it does not include or replace
`bwrap`/`unpriv_bwrap`. Install or remove it with:

```sh
deploy/overhaul/apparmor/install-artex-bwrap-netns.sh
deploy/overhaul/apparmor/install-artex-bwrap-netns.sh --rollback
```

The installer copies the pinned `/usr/bin/bwrap` binary to the dedicated path and loads only the new
profile. It never edits the shared profile. `ARTEX_NETNS_RAW_BWRAP` can select a reviewed alternate
path; the default is the path above. A missing/old binary, missing or stale attestation, disconnected
tunnel, non-`wg0-mullvad` interface, DAITA/lockdown loss, or non-public exit refuses raw admission and
closes the entire controller. There is no fallback to ordinary bwrap. The trusted attestation producer
must refresh at least every 15 seconds during raw work, and the owned gateway must retain its immediate
`oifname != "wg0-mullvad"` drop so packets fail closed even between admission checks.

## Evidence and teardown

Each controller owns one namespace and relay. `Close` kills the relay, drains and gracefully stops
tcpdump, removes only the session's nft table/routes/veth/iptables entries, and leaves the pcap and
logs as evidence. It is idempotent. The capture log records kernel drops; a missing target in the
final pcap is a failed recording test, not a successful attribution audit.

The opt-in integration test is:

```sh
ARTEX_RUN_NETNS_INTEGRATION=1 \
ARTEX_NETNS_INTEGRATION_TARGET=<owned-public-IP> \
# plus the required environment above and an already-provisioned owned gateway
go test ./sandbox -run '^TestNetnsBrokerOwnedIntegration$' -v
```

It is skipped by default because it changes host network state. The job harness supplies the remote
gateway setup/teardown and fresh attestation. The test does not prove native JA4/HTTP2 fingerprints,
all tool classes, or `non_mullvad=[]`; those remain separate A7 gates. The current owned public
endpoint refuses TCP/22, which is recorded as a refusal rather than a service success.

Mullvad 2026.5 has no port-forward command. Reverse callbacks and target-to-target pivots are
therefore disabled; no reverse-handler capability is implied by this broker.
