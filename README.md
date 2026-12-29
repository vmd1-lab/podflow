# podflow

Per-pod network flow agent. One pod per node (DaemonSet `podflow` in `monitoring`, host network) reads the node's
conntrack table over netlink, attributes every flow to a pod (or to the node for host-network traffic), and produces

- **Prometheus metrics** on `NODE_IP:9477/metrics` (per-pod rx/tx bytes by application and category, closed flows,
  workload-to-workload peer bytes, agent health), and
- **JSON flow lines on stdout** that promtail ships to Loki (`event="close"` when a flow ends, `event="active"` every
  60s for flows that moved data).

The design, measurements and phases are in
kubernetes/resources/observability/monitoring/PODFLOW-PLAN.md.

## Develop

```bash
cd controllers/podflow
go test -race ./...
GOOS=linux GOARCH=amd64 go build .
```

The netlink and sniffer code is Linux-only; everything else builds and is tested on any OS. To try the real agent on a
node, copy the binary and a `kubectl get pods,services,nodes -A -o json` snapshot there and run it with
`PODFLOW_KUBE_FIXTURES`, `NODE_NAME` and a spare `METRICS_PORT` as root (after `podflow -init`).
