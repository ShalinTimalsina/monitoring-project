# Quick Revision Card — WEB-01 + MONITOR

Use this when you already know how the system was built and just need to **remember what to check**.

## Architecture in 20 seconds

| Question | Answer |
|---|---|
| What scans known OS-package CVEs? | **Trivy** on `web-01` |
| What detects process behavior? | **Falco** on `web-01` |
| Who exposes metrics? | **Node Exporter** on `web-01:9100` |
| Who collects logs? | **Alloy** reads `events.json` + `findings.log` |
| Who stores metrics? | **Prometheus** on `monitor` |
| Who stores logs? | **Loki** on `monitor` |
| Who shows the dashboard? | **Grafana** on `monitor:3000` |

**Metrics:** Trivy → `trivy.prom` → Node Exporter ← Prometheus → Grafana.

**Logs:** Falco / Trivy logs → Alloy → Loki ← Grafana.

## Files used by the lab

| Host | Checked-in files |
|---|---|
| `monitor` | [Compose](../configs/monitor/docker-compose/compose.yaml), [Loki](../configs/monitor/loki/loki-config.yaml), [Prometheus](../configs/monitor/prometheus/prometheus.yml) |
| `web-01` | [Trivy script](../configs/web-01/trivy-textfile.sh), [service](../configs/web-01/trivy-scan.service), [timer](../configs/web-01/trivy-scan.timer), [Falco rule](../configs/web-01/falco_rules.local.yaml), [Alloy pipeline](../configs/web-01/alloy-security-logs.alloy) |

The [current timer](../configs/web-01/trivy-scan.timer) starts a scan five minutes after boot and schedules daily scans, delayed by up to 30 minutes. The [timer screenshot](../screenshots/12-scheduled-scan.png) shows an earlier six-hour lab schedule.

## On WEB-01 — service health

```bash
systemctl is-active prometheus-node-exporter
systemctl is-active falco-modern-bpf.service
systemctl is-active alloy
systemctl list-timers --all | grep trivy
```

## On WEB-01 — manually refresh the vulnerability scan

```bash
sudo systemctl start trivy-scan.service
sudo journalctl -u trivy-scan.service -n 30 --no-pager
curl -s localhost:9100/metrics | grep '^trivy_'
```

## On WEB-01 — harmless Falco proof

```bash
php -r 'system("id");'
sudo tail -n 3 /var/log/falco/events.json
sudo -u alloy head -n 1 /var/log/falco/events.json
```

## On MONITOR — Compose file and its source paths

```text
~/security-monitoring/
├── docker-compose/compose.yaml
├── loki/loki-config.yaml
└── prometheus/prometheus.yml
```

**Remember:** `../` from `docker-compose/` moves up to `security-monitoring/`, so the two file bind mounts are `../loki/loki-config.yaml` and `../prometheus/prometheus.yml`. Both are read-only (`:ro`). **Named volumes** such as `loki-data:/loki` are different: they persist application data.

```bash
cd ~/security-monitoring/docker-compose
test -f ../loki/loki-config.yaml && echo "Loki config found"
test -f ../prometheus/prometheus.yml && echo "Prometheus config found"
sudo docker compose config -q
```

## On MONITOR — stack health

```bash
cd ~/security-monitoring/docker-compose
sudo docker compose ps
curl -s http://172.16.0.3:3100/ready
curl -s http://172.16.0.3:9090/-/ready
```

## Grafana queries

**Host available** (Prometheus):

```promql
up{job="web-01"}
```

**Total vulnerabilities** (Prometheus):

```promql
sum(trivy_vulnerabilities{job="web-01"})
```

**Scan age in seconds** (Prometheus):

```promql
time() - max(trivy_last_scan_timestamp_seconds{job="web-01"})
```

**Falco logs** (Loki):

```logql
{job="falco"}
```

**Trivy findings** (Loki):

```logql
{job="trivy"}
```

## Remember the common failures

| Symptom | First thing to inspect |
|---|---|
| No Trivy metrics | `trivy.prom`, Node Exporter `/metrics`, `journalctl -u trivy-scan.service` |
| No Falco logs | `events.json`, Alloy ACL, `journalctl -u alloy` |
| Loki won't start | `sudo docker compose logs --tail=50 loki`; check relative config mount |
| Grafana data source fails | Use `http://prometheus:9090` / `http://loki:3100`, not `localhost` |
| `203/EXEC` | First line of script must be `#!/usr/bin/env bash`; executable bit |
| Timer seems inactive | `systemctl cat trivy-scan.timer`; `systemctl list-timers --all` |

[Return to the complete walkthrough](../README.md)
