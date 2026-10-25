# podflow

Per-pod network flow agent. One pod per node (DaemonSet `podflow` in `monitoring`, host network) reads the node's
conntrack table over netlink, attributes every flow to a pod (or to the node for host-network traffic), and produces

- **Prometheus metrics** on `NODE_IP:9477/metrics` (per-pod rx/tx bytes by application and category, closed flows,
  workload-to-workload peer bytes, agent health), and
- **JSON flow lines on stdout** that promtail ships to Loki (`event="close"` when a flow ends, `event="active"` every
  60s for flows that moved data).

The design, measurements and phases are in
[kubernetes/resources/observability/monitoring/PODFLOW-PLAN.md](../../kubernetes/resources/observability/monitoring/PODFLOW-PLAN.md).

## How it works

| Piece | File | Notes |
| :--- | :--- | :--- |
| Conntrack | `conntrack_parse.go`, `conntrack_linux.go` | NEW/DESTROY events plus a full dump every 30s. The dump is the source of truth for byte counts, because the kernel drops events under load (seen on hades-02); a flow missing from the dump is closed from its last counters. IPv4 only. |
| Identity | `kube.go`, `enrich.go` | In-memory pod/Service/node cache from list+watch (no client-go, for memory). A pod IP, a Service IP (with the real backend from the reply tuple), a node (its addresses, flannel `.0`/`.1`, local addresses), else `tailnet` / `lan` / `external`. |
| Hostnames | `dns.go`, `dns_linux.go` | Learns IP to name from DNS responses seen on any interface (BPF filter, UDP source port 53). Host-network pods resolve through the node resolver, so `cni0` alone is not enough. |
| Country/ASN | `enrich.go` | GeoLite2-Country and GeoLite2-ASN from `/geoip` (kept fresh by geoip-updater). Both optional. |
| Classification | `classify.go` | Ordered rules (port, protocol, hostname suffix, ASN organisation, namespace) give an application and category. `RULES_FILE` (a JSON array of rules) is prepended to the defaults. Not deep packet inspection. |
| Output | `flows.go`, `metrics.go` | Every flow is logged once cluster-wide: by the node hosting its source (an outside client is logged by the destination's node). Flows under `SHORT_BYTES` (plus all ICMP and DNS) are aggregated per window into one line with a `count`. Overlay (vxlan between nodes) is counted in metrics but not logged unless `LOG_OVERLAY=true`. |

## Tailnet mode (`TAILNET=true`)

Who sent the traffic that leaves through a Tailscale exit node or subnet router? The core view only sees the proxy
pod after its NAT. With `TAILNET=true` the same process also finds the Tailscale proxy pods on its node
(`tailscale/ts-*`), enters each pod's network namespace (`setns`; needs `hostPID` and a privileged container) and
reads conntrack there, where the original source is still the client's tailnet address. It switches on conntrack
accounting inside each pod's namespace (the setting is per namespace and off in new ones). Device names come from the
pod's own tailscaled through its local API socket (`/proc/<pid>/root/tmp/tailscaled.sock`,
`GET /localapi/v0/status`): no Tailscale API key or OAuth client, nothing to expire. The proxy pod's own traffic is
ignored (the core view covers it).

It is deliberately part of the main process, not a second DaemonSet: on the 1GB edge nodes every extra pod (container
shim, pause container, its own caches) pushes the node into page-cache thrashing, and nodes without Tailscale pods
pay nothing.

- Metrics: `podflow_tailnet_bytes_total{device,exit_node,direction,application,category}`,
  `podflow_tailnet_flows_total{device,exit_node,application,category}`, `podflow_tailnet_devices{exit_node}`.
- Flow lines (same stream and labels as the core view) have `src.kind="tailnet"`, `src.name` (device), `src.owner`
  and `exit_node`. Traffic between two tailnet devices that never touches a Tailscale pod in this cluster is invisible.

`-init` turns on `net.netfilter.nf_conntrack_acct` and `nf_conntrack_timestamp` (both off by default) and exits; the
DaemonSet runs it as a privileged init container. The main container needs `NET_ADMIN` (conntrack netlink,
`SO_RCVBUFFORCE`) and `NET_RAW` (DNS sniffing).

## Configuration (environment)

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `NODE_NAME` | required | This node (downward API). |
| `NODE_IP` | `0.0.0.0` | Address the metrics server binds to (the node's internal IP, so edge nodes do not expose it publicly). |
| `METRICS_PORT` | `9477` | |
| `DUMP_INTERVAL` | `30s` | Conntrack dump (metrics resolution). |
| `ACTIVE_INTERVAL` | `60s` | Period of `active` lines. |
| `AGG_WINDOW` | `60s` | Aggregation window for short flows. |
| `SHORT_BYTES` | `1024` | Flows below this many bytes are aggregated. |
| `MIN_ACTIVE_BYTES` | `1024` | Minimum bytes in an interval for an `active` line. |
| `LOG_OVERLAY` | `false` | Also log node-to-node vxlan flows. |
| `TAILNET` | `false` | Attribute Tailscale proxy pods' forwarded traffic to tailnet devices (see above). |
| `GEOIP_DIR` | `/geoip` | GeoLite2 databases. |
| `RULES_FILE` | none | Extra classification rules (JSON array of `{app, category, proto, dports, host_suffix, org, ns, dst_kind}`), matched before the defaults. |
| `PODFLOW_KUBE_FIXTURES` | none | Directory with `pods.json`, `services.json`, `nodes.json` (`kubectl get -o json`), for running off-cluster. |

## Metrics

Label names avoid `namespace`, `pod` and `app`: the `kubernetes-pods` scrape job copies the pod's own labels (including `app=podflow`) onto every series, which would shadow them.

- `podflow_bytes_total{ns,pod_name,workload,direction,application,category}`: `direction` is `tx`/`rx` from the pod's view.
  Host-network and node traffic appears as `ns="_host"`, `pod_name=<node>`.
- `podflow_flows_total{ns,pod_name,workload,application,category}`
- `podflow_peer_bytes_total{ns,workload,direction,peer_kind,peer_ns,peer_workload,peer_country}`
- Health: `podflow_conntrack_events_total`, `podflow_conntrack_overflows_total`, `podflow_dump_*`,
  `podflow_flow_table_entries`, `podflow_dns_*`, `podflow_unresolved_endpoints_total`,
  `podflow_flows_without_counters_total`, `podflow_log_lines_total`, `podflow_process_resident_memory_bytes`.

Series for pods that stopped sending are dropped from the agent after 3 hours.

## Develop

```bash
cd controllers/podflow
go test -race ./...
GOOS=linux GOARCH=amd64 go build .
```

The netlink and sniffer code is Linux-only; everything else builds and is tested on any OS. To try the real agent on a
node, copy the binary and a `kubectl get pods,services,nodes -A -o json` snapshot there and run it with
`PODFLOW_KUBE_FIXTURES`, `NODE_NAME` and a spare `METRICS_PORT` as root (after `podflow -init`).
