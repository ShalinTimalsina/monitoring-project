# Centralized Security Monitoring — Two-VM Lab

**Step-by-step setup · Explanations · Commands from the checked-in configs · 23 lab screenshots**

> **Goal:** Build one Linux server that **detects vulnerabilities and suspicious runtime activity**, plus one central server that **stores the data and displays it in Grafana**.
>
> **Project status:** The project owner confirmed that the two-VM deployment, scheduled scanning, Falco event detection, Alloy forwarding, Prometheus metrics, Loki logs, and Grafana queries are working. This is a **rebuild and revision guide**, not a live export from those VMs.

**Use this document in two ways:**

- **Revising your existing project?** Run the read-only commands, inspect the live files, and review the lab screenshots. **Do not reinstall software or overwrite working configs.**
- **Setting up fresh machines?** Follow the steps in order, use the provided example files, and change the IP addresses to match your own network.

**Configuration source:** The full code blocks below match the current files in [`configs/`](configs/). On an existing VM, inspect installed files before replacing them. The timer runs daily and also schedules a scan after boot, as explained in Step 9.2.


Commands that refer to `configs/` assume this repository is available on both VMs. Run those commands from the repository root.

---

## Table of contents

1. [The problem and project goal](#1-the-problem-and-project-goal)
2. [Architecture: what talks to what](#2-architecture-what-talks-to-what)
3. [Servers, ports, and preparation](#3-servers-ports-and-preparation)
4. [MONITOR — Install Docker](#4-monitor--install-docker)
5. [MONITOR — Configure Loki, Prometheus, Grafana](#5-monitor--configure-loki-prometheus-grafana)
6. [WEB-01 — Install PHP and Node Exporter](#6-web-01--install-php-and-node-exporter)
7. [WEB-01 — Install Trivy](#7-web-01--install-trivy)
8. [WEB-01 — Convert Trivy scans into metrics and logs](#8-web-01--convert-trivy-scans-into-metrics-and-logs)
9. [WEB-01 — Set up systemd service and timer](#9-web-01--set-up-systemd-service-and-timer)
10. [WEB-01 — Configure Falco runtime detection](#10-web-01--configure-falco-runtime-detection)
11. [WEB-01 — Configure Grafana Alloy log forwarding](#11-web-01--configure-grafana-alloy-log-forwarding)
12. [MONITOR — Set up Grafana data sources](#12-monitor--set-up-grafana-data-sources)
13. [Build a small, informative Grafana dashboard](#13-build-a-small-informative-grafana-dashboard)
14. [Final live demonstration](#14-final-live-demonstration)
15. [What went wrong: troubleshooting journal](#15-what-went-wrong-troubleshooting-journal)
16. [How to debug any break in this architecture](#16-how-to-debug-any-break-in-this-architecture)
17. [Quick revision: command meanings](#17-quick-revision-command-meanings)
18. [Screenshot index](#18-screenshot-index)
19. [How to put this project on GitHub](#19-how-to-put-this-project-on-github)
20. [Limits and next improvements](#20-limits-and-next-improvements)

---

## 1. The problem and project goal

**Problem:** If you manage many Linux servers, checking software versions, CVEs, logs, and suspicious activity manually through SSH is slow and difficult to scale.

**What this project solves:**

- **Trivy:** What known vulnerabilities exist in the scanned operating-system packages?
- **Falco:** Did suspicious runtime behavior occur?
- **Prometheus:** How do the numerical metrics change over time?
- **Loki:** Where can we search the detailed logs and alerts?
- **Grafana:** Can we see everything in one place?

**Not included:** Automatic patching, automatic blocking of attacks, or guaranteed detection of every CVE/exploit.

## 2. Architecture: what talks to what

![Two-VM monitoring architecture](diagrams/01-architecture-diagram.png)

**The same flow as editable Mermaid:**

```mermaid
flowchart LR
  subgraph WEB["WEB-01 · 172.16.0.2 · Ubuntu"]
    TIMER["systemd timer + service"] -->|"starts"| TRIVY["Trivy scan script"]
    TRIVY -->|"writes trivy.prom"| NODE["Node Exporter :9100"]
    TRIVY -->|"findings.log"| ALLOY["Grafana Alloy"]
    FALCO["Falco · modern eBPF"] -->|"events.json"| ALLOY
  end
  subgraph MON["MONITOR · 172.16.0.3 · Docker Compose"]
    PROM["Prometheus :9090"]
    LOKI["Loki :3100"]
    GRAF["Grafana :3000"]
    GRAF -->|"PromQL queries"| PROM
    GRAF -->|"LogQL queries"| LOKI
  end
  PROM -->|"HTTP GET /metrics every 15s"| NODE
  ALLOY -->|"HTTP POST logs"| LOKI
  ADMIN["Security analyst"] --> GRAF
```

### The two important pipelines

**Metrics — Prometheus pulls:**

```text
Trivy scan → trivy.prom → Node Exporter (:9100)
                                      ↑
                           Prometheus HTTP GET /metrics
                                      ↓
                                  Grafana
```

**Logs — Alloy pushes:**

```text
Falco → events.json ──────┐
                          ├─→ Alloy → HTTP POST → Loki → Grafana
Trivy → findings.log ─────┘
```

**Why the arrows matter:** Prometheus contacts Node Exporter every **15 seconds**. Alloy initiates a connection to Loki when forwarding logs. Grafana **queries** Prometheus and Loki; it doesn't scan hosts itself.

The [architecture diagram](diagrams/01-architecture-diagram.png) appears above.


## 3. Servers, ports, and preparation

| Server | IP used in this lab | What runs there |
|---|---|---|
| `web-01` | `172.16.0.2` | Ubuntu, PHP, Trivy, Falco, Node Exporter, Alloy, systemd |
| `monitor` | `172.16.0.3` | Ubuntu, Docker Compose, Loki, Prometheus, Grafana |

| Traffic | Direction | Why |
|---|---|---|
| TCP **9100** | `monitor → web-01` | Prometheus scrapes Node Exporter `/metrics` |
| TCP **3100** | `web-01 → monitor` | Alloy sends logs to Loki |
| TCP **3000** | Browser/lab proxy → `monitor` | Open Grafana UI |
| Internal Docker DNS | Grafana → `prometheus:9090` and `loki:3100` | Query the two data sources |

### Step 3.1 — Check the VMs (on **both** servers)

**What?** Identify the hostname, Ubuntu version, kernel, IP addresses, routes, and current Linux user.

```bash
hostname
cat /etc/os-release
uname -r
ip -br addr
ip route
id
```

**Why these commands?** `uname -r` matters for Falco's eBPF support; `ip -br addr` identifies the server address; `ip route` shows the network path.

![02 Web 01 Baseline](screenshots/02-web-01-baseline.png)

*02-web-01-baseline.png — 02 Web 01 Baseline.*

![03 Monitor Baseline](screenshots/03-monitor-baseline.png)

*03-monitor-baseline.png — 03 Monitor Baseline.*


### Step 3.2 — Install basic utilities (on **both**)

```bash
sudo apt-get update
sudo apt-get install -y curl wget ca-certificates gnupg jq acl
```

- `apt-get update` downloads package indexes; it does **not** upgrade installed packages.
- `jq` processes Trivy's JSON scan results.
- `acl` provides `setfacl`, needed for Alloy's read permission on Falco logs.

### Step 3.3 — Verify the private connection

```bash
# From web-01
ping -c 3 172.16.0.3

# After Loki is running on monitor:
curl -i --connect-timeout 5 http://172.16.0.3:3100/ready
```

Expected after Loki starts: an HTTP 200/`ready` response. Ping may be filtered, so an application-level HTTP check is more definitive.

![04 Connectivity](screenshots/04-connectivity.png)

*04-connectivity.png — 04 Connectivity.*


## 4. MONITOR — Install Docker

**What?** Docker runs Loki, Prometheus, and Grafana in separate containers. **Why?** It makes the stack easier to start, update, and recreate using one Compose file.

> **Already running?** Skip installation. Capture `sudo docker compose ps` and `sudo docker compose version` instead. These are fresh-VM commands; check the [official Docker Ubuntu instructions](https://docs.docker.com/engine/install/ubuntu/) if your Ubuntu release changes.

### Step 4.1 — Add Docker's APT repository

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
```

**Breakdown:** `install -d` creates a directory; `-m 0755` sets permissions; `curl -fsSL` downloads the repository signing key and fails on HTTP errors.

```bash
sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF

sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io \
  docker-buildx-plugin docker-compose-plugin
```

**Why the `.sources` file?** It tells APT where to find Docker packages and which signing key should validate the repository.

### Step 4.2 — Start and verify Docker

```bash
sudo systemctl enable --now docker
sudo docker --version
sudo docker compose version
sudo docker run --rm hello-world
```

- `enable --now` enables Docker for future boots **and** starts it now.
- `docker run --rm` removes the temporary test container when it exits.
- We used `sudo docker` because the lab user initially lacked access to the Docker socket.

![05 Docker Compose](screenshots/05-docker-compose.png)

*05-docker-compose.png — 05 Docker Compose.*


## 5. MONITOR — Configure Loki, Prometheus, Grafana

### Step 5.1 — Copy the monitor configuration

From the repository root on a fresh `monitor` VM, copy the checked-in files with their relative paths intact:

```bash
mkdir -p ~/security-monitoring
cp -a configs/monitor/. ~/security-monitoring/
cd ~/security-monitoring/docker-compose
pwd
ls -lah ../loki ../prometheus
```

**Why this layout?** `compose.yaml` lives in its own `docker-compose/` folder. Loki and Prometheus each keep their configuration files in separate sibling folders. **Docker Compose resolves relative bind-mount source paths from the Compose file directory** (in this single-file setup), not from the container's working directory.

- `../` moves up from `docker-compose/` to `security-monitoring/`.
- `../loki/loki-config.yaml` then points into the sibling `loki/` folder.
- `../prometheus/prometheus.yml` similarly points into the sibling `prometheus/` folder.

This layout separates the deployment file (which starts containers) from the application configuration files (which tell Loki and Prometheus how to behave).

```text
~/security-monitoring/
├── docker-compose/
│   └── compose.yaml
├── loki/
│   └── loki-config.yaml
└── prometheus/
    └── prometheus.yml
```

### Step 5.2 — Review `~/security-monitoring/docker-compose/compose.yaml`

**What?** A declarative definition of all three containers, ports, configs, and persistent storage.

```bash
cat ~/security-monitoring/docker-compose/compose.yaml
```

This is the checked-in [`configs/monitor/docker-compose/compose.yaml`](configs/monitor/docker-compose/compose.yaml), copied above:

```yaml
services:
  loki:
    image: grafana/loki:3.7.0
    container_name: loki
    restart: unless-stopped

    ports:
      - "172.16.0.3:3100:3100"

    volumes:
      - ../loki/loki-config.yaml:/etc/loki/config.yaml:ro
      - loki-data:/loki

    command:
      - "-config.file=/etc/loki/config.yaml"

  prometheus:
    image: prom/prometheus:v3.7.3
    container_name: prometheus
    restart: unless-stopped

    ports:
      - "172.16.0.3:9090:9090"

    volumes:
      - ../prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - prometheus-data:/prometheus

    command:
      - "--config.file=/etc/prometheus/prometheus.yml"
      - "--storage.tsdb.path=/prometheus"
      - "--storage.tsdb.retention.time=15d"

  grafana:
    image: grafana/grafana:12.3.1
    container_name: grafana
    restart: unless-stopped

    ports:
      - "172.16.0.3:3000:3000"

    volumes:
      - grafana-data:/var/lib/grafana

    depends_on:
      - prometheus
      - loki

volumes:
  loki-data:
  prometheus-data:
  grafana-data:
```

**Key lines:**

- `image:` pins the container image version used in the lab.
- `172.16.0.3:3000:3000` means **host IP : host port : container port**.
- `../loki/loki-config.yaml:/etc/loki/config.yaml:ro` is a **file bind mount**: **host source** `../loki/loki-config.yaml` → **container destination** `/etc/loki/config.yaml`; `ro` means **read-only**.
- `../prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro` follows the same rule for Prometheus.
- `../` is needed in **both** paths because `compose.yaml` is one folder deeper than the shared `security-monitoring/` directory.
- **Don't confuse these** with `loki-data:/loki` and `prometheus-data:/prometheus`: those are **named volumes** used for data persistence, not host config-file paths.
- `loki-data:/loki` stores data outside the container's writable layer.
- `restart: unless-stopped` gives automatic container restart behavior; `depends_on` controls startup order, not readiness.

See the complete [Compose file](configs/monitor/docker-compose/compose.yaml) above.


### Step 5.3 — Review `~/security-monitoring/loki/loki-config.yaml`

```bash
cat ~/security-monitoring/loki/loki-config.yaml
```

The complete file is [`configs/monitor/loki/loki-config.yaml`](configs/monitor/loki/loki-config.yaml).

```yaml
auth_enabled: false

server:
  http_listen_port: 3100

common:
  instance_addr: 127.0.0.1
  path_prefix: /loki
  storage:
    filesystem:
      chunks_directory: /loki/chunks
      rules_directory: /loki/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory

schema_config:
  configs:
    - from: 2020-10-24
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h

analytics:
  reporting_enabled: false
```

**What/why?** Loki listens on port `3100`; its TSDB index and log chunks live under `/loki` in persistent Docker storage. `auth_enabled: false` is **for this isolated lab**, not an internet-facing deployment.

### Step 5.4 — Review `~/security-monitoring/prometheus/prometheus.yml`

```bash
cat ~/security-monitoring/prometheus/prometheus.yml
```

The complete file is [`configs/monitor/prometheus/prometheus.yml`](configs/monitor/prometheus/prometheus.yml).

```yaml
global:
  scrape_interval: 15s
  evaluation_interval: 15s

scrape_configs:
  - job_name: "web-01"
    static_configs:
      - targets:
          - "172.16.0.2:9100"
```

**What/why?** Every `15s`, Prometheus performs an HTTP GET against `172.16.0.2:9100/metrics`. `job_name: web-01` becomes the `job` label you use in PromQL.

### Step 5.5 — Verify paths, validate, and start the stack

**Before starting containers**, confirm the host files actually exist. If a bind-mount source file is missing, Docker may create a directory at that location; a container expecting a YAML **file** then fails with an error such as **"is a directory"**.

```bash
cd ~/security-monitoring/docker-compose

# Follow the source paths that appear in compose.yaml:
realpath ../loki/loki-config.yaml
realpath ../prometheus/prometheus.yml

# These should both print a success message:
test -f ../loki/loki-config.yaml && echo "Loki config file exists"
test -f ../prometheus/prometheus.yml && echo "Prometheus config file exists"

# Validate the Compose configuration:
sudo docker compose config -q
sudo docker compose up -d
sudo docker compose ps

# Check both backend services:
curl -i http://172.16.0.3:3100/ready
curl -i http://172.16.0.3:9090/-/ready
```

- `realpath ../loki/loki-config.yaml`: show the absolute path Compose will use for the Loki bind mount.
- `test -f FILE`: ensure the source is a **regular file**, not an accidentally created directory.
- `compose config -q`: validate the Compose YAML without printing it; this alone does **not** replace verifying source files.
- `compose up -d`: start all services in the background.
- `/ready` and `/-/ready`: check whether Loki and Prometheus are ready to serve requests.

> **Already moved an existing working Compose stack?** Docker Compose normally derives a project name from its directory. Changing `loki/` to `docker-compose/` can change the default project name and therefore the names of its Docker volumes (for example, `loki_loki-data` versus `docker-compose_loki-data`). Before recreating anything, inspect `sudo docker compose ls` and `sudo docker volume ls`. If you must retain the old project identity, run Compose with the old project name (for example, `sudo docker compose -p loki ...` **only if `loki` was your previous project name**) or explicitly set an equivalent `name:` in the Compose file. Never delete old volumes while investigating; inspect the existing project and its data first.

![06 Loki Ready](screenshots/06-loki-ready.png)

*06-loki-ready.png — 06 Loki Ready.*

![07 A Prometheus Config](screenshots/07(a)-prometheus-config.png)

*07(a)-prometheus-config.png — 07 A Prometheus Config.*

![07 B Prometheus Target](screenshots/07(b)-prometheus-target.png)

*07(b)-prometheus-target.png — 07 B Prometheus Target.*

![08 Compose](screenshots/08-compose.png)

*08-compose.png — 08 Compose.*


**If something fails:**

```bash
sudo docker compose logs --tail=50 loki
sudo docker compose logs --tail=50 prometheus
sudo docker compose logs --tail=50 grafana
```

## 6. WEB-01 — Install PHP and Node Exporter

**What?** PHP provides a controlled test for Falco. Node Exporter exposes Linux host metrics and custom Trivy metrics on TCP `9100`.

### Step 6.1 — Install and start Node Exporter

```bash
sudo apt-get update
sudo apt-get install -y php-cli php-fpm jq prometheus-node-exporter
php -v
sudo systemctl enable --now prometheus-node-exporter
sudo systemctl status prometheus-node-exporter --no-pager
```

### Step 6.2 — Check its textfile collector configuration

```bash
sudo systemctl cat prometheus-node-exporter
cat /etc/default/prometheus-node-exporter 2>/dev/null || true
ps -ef | grep '[n]ode_exporter'
sudo mkdir -p /var/lib/prometheus/node-exporter
```

If your package reads `/etc/default/prometheus-node-exporter`, ensure its existing `ARGS=` contains this flag (don't blindly duplicate or replace other arguments):

```bash
# Example ARGS value inside the file (NOT a command to run in isolation):
ARGS="--collector.textfile.directory=/var/lib/prometheus/node-exporter"
```

**Why?** Node Exporter must know which directory contains custom `.prom` metric files.

```bash
sudo systemctl restart prometheus-node-exporter
curl -s http://127.0.0.1:9100/metrics | head -n 12
sudo ss -lntp | grep :9100
```

**Verify from MONITOR** (after it starts):

```bash
curl -s http://172.16.0.2:9100/metrics | head
```

![09 Node Exporter From Monitor](screenshots/09-node-exporter-from-monitor.png)

*09-node-exporter-from-monitor.png — 09 Node Exporter From Monitor.*


## 7. WEB-01 — Install Trivy

**What?** Trivy identifies known vulnerabilities in **installed OS packages**; it is not limited to PHP. It doesn't imply a vulnerability was exploited.

### Step 7.1 — Add the Trivy repository (new machine only)

```bash
sudo apt-get install -y wget gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key \
  | gpg --dearmor \
  | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null

echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
  | sudo tee /etc/apt/sources.list.d/trivy.list

sudo apt-get update
sudo apt-get install -y trivy
trivy --version
```

If the repository URL or vendor packaging has changed, use the current [Trivy installation guide](https://trivy.dev/docs/latest/getting-started/installation/) rather than forcing an obsolete repository.

### Step 7.2 — Run your first human-readable scan

```bash
sudo trivy rootfs / --pkg-types os --scanners vuln --format table
```

- `rootfs /`: inspect the current root filesystem.
- `--pkg-types os`: focus on operating-system packages.
- `--scanners vuln`: find known vulnerabilities.
- `--format table`: show readable results.

![10 Trivy Scan](screenshots/10-trivy-scan.png)

*10-trivy-scan.png — 10 Trivy Scan.*


## 8. WEB-01 — Convert Trivy scans into metrics and logs

**Why is a script needed?** Raw JSON is useful for reports, but Prometheus expects metrics with names and numeric values. The script converts Trivy output to `.prom` and a searchable log.

```text
Trivy rootfs scan
  ├── trivy.prom → Node Exporter → Prometheus
  └── findings.log → Alloy → Loki
```

### Step 8.1 — Install the scanning script

```bash
sudo install -m 0755 configs/web-01/trivy-textfile.sh /usr/local/bin/trivy-textfile.sh
```

**The exact script from [`configs/web-01/trivy-textfile.sh`](configs/web-01/trivy-textfile.sh):**

```bash
#!/usr/bin/env bash
# /usr/local/bin/trivy-textfile.sh
set -euo pipefail

OUT_DIR=/var/lib/prometheus/node-exporter
LOG_DIR=/var/log/trivy
mkdir -p "$OUT_DIR" "$LOG_DIR"

WORK=$(mktemp -d)
TMP=$(mktemp "$OUT_DIR/.trivy.XXXXXX")
trap 'rm -rf "$WORK" "$TMP"' EXIT

trivy rootfs / \
  --scanners vuln --pkg-types os \
  --skip-dirs /proc,/sys,/dev,/run \
  --format json --quiet --output "$WORK/report.json"

{
  jq -r '
    [.Results[]? | .Vulnerabilities[]?] as $v
    | "# HELP trivy_vulnerabilities Vulnerabilities found by Trivy, by severity.",
      "# TYPE trivy_vulnerabilities gauge",
      (["CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN"][] as $s
        | "trivy_vulnerabilities{severity=\"\($s)\"} \([$v[] | select(.Severity == $s)] | length)"),
      "# HELP trivy_fixable_vulnerabilities Vulnerabilities that already have a fixed version.",
      "# TYPE trivy_fixable_vulnerabilities gauge",
      (["CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN"][] as $s
        | "trivy_fixable_vulnerabilities{severity=\"\($s)\"} \([$v[] | select(.Severity == $s and .FixedVersion != null)] | length)"),
      "# HELP trivy_vulnerability_info One series per HIGH or CRITICAL finding.",
      "# TYPE trivy_vulnerability_info gauge",
      ($v[] | select(.Severity == "CRITICAL" or .Severity == "HIGH")
        | "trivy_vulnerability_info{cve=\"\(.VulnerabilityID)\",package=\"\(.PkgName)\",installed=\"\(.InstalledVersion)\",fixed=\"\(.FixedVersion // "none")\",severity=\"\(.Severity)\"} 1")
  ' "$WORK/report.json"

  echo "# HELP host_package_info Installed PHP packages and versions."
  echo "# TYPE host_package_info gauge"
  { dpkg-query -W -f='${Package} ${Version}\n' 'php*' || true; } \
    | awk '{printf "host_package_info{package=\"%s\",version=\"%s\"} 1\n", $1, $2}'

  echo "# HELP trivy_last_scan_timestamp_seconds Unix time of the last successful scan."
  echo "# TYPE trivy_last_scan_timestamp_seconds gauge"
  echo "trivy_last_scan_timestamp_seconds $(date +%s)"
} > "$TMP"

# Findings as JSON lines for Loki
jq -c --arg host "$(hostname)" '
  .Results[]?.Vulnerabilities[]?
  | select(.Severity == "CRITICAL" or .Severity == "HIGH")
  | {host: $host, cve: .VulnerabilityID, package: .PkgName, installed: .InstalledVersion,
     fixed: (.FixedVersion // "none"), severity: .Severity}
' "$WORK/report.json" >> "$LOG_DIR/findings.log"

chmod 644 "$TMP"
mv "$TMP" "$OUT_DIR/trivy.prom"
```

**What the important pieces mean:**

- `#!/usr/bin/env bash` must be at the very beginning: tells Linux which interpreter executes the script.
- `set -euo pipefail`: fail on command errors, unset variables, or failing piped commands.
- `mktemp`: write intermediate files safely.
- `jq`: convert Trivy JSON into vulnerability counts and per-finding records.
- `mv` of the completed `.prom`: atomic replacement, avoiding half-written metrics.
- `trivy_last_scan_timestamp_seconds`: record when the scan completed, allowing freshness monitoring.
- `>> findings.log`: append findings; repeated scans may repeat the same entries.

### Step 8.2 — Run and verify it

```bash
sudo /usr/local/bin/trivy-textfile.sh

# Verify the outputs:
sudo ls -lh /var/log/trivy/findings.log
sudo head -n 20 /var/lib/prometheus/node-exporter/trivy.prom
curl -s http://localhost:9100/metrics | grep '^trivy_'
```

**Expected:** Metrics such as `trivy_vulnerabilities{severity="HIGH"}` and `trivy_last_scan_timestamp_seconds` appear in the Node Exporter response. A successful scan can still report **zero** vulnerabilities for a given severity.

The script above is [trivy-textfile.sh](configs/web-01/trivy-textfile.sh).

![11 Metric](screenshots/11-metric.png)

*11-metric.png — 11 Metric.*


## 9. WEB-01 — Set up systemd service and timer

**Remember:** The **service = what runs**; the **timer = when it runs**. The schedule is managed independently of Grafana's auto-refresh.

### Step 9.1 — Service definition

```bash
sudo install -m 0644 configs/web-01/trivy-scan.service /etc/systemd/system/trivy-scan.service
```

```ini
[Unit]
Description=Trivy scan exported as Prometheus metrics
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/trivy-textfile.sh
```

- `Type=oneshot`: run once and exit; `inactive (dead)` after success is normal.
- `ExecStart`: absolute path of the executable script.

### Step 9.2 — Timer definition

```bash
sudo install -m 0644 configs/web-01/trivy-scan.timer /etc/systemd/system/trivy-scan.timer
```

```ini
[Unit]
Description=Daily Trivy scan

[Timer]
OnBootSec=5min
OnCalendar=daily
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
```

**The checked-in [`trivy-scan.timer`](configs/web-01/trivy-scan.timer) schedules a scan five minutes after boot and once each day. `RandomizedDelaySec=30min` may spread the calendar start across a 30-minute window; `Persistent=true` catches a missed daily run after downtime. The earlier [timer capture](screenshots/12-scheduled-scan.png) shows the lab's former six-hour schedule.**

### Step 9.3 — Enable, inspect, and manually trigger

```bash
# Validate the installed timer before enabling it.
sudo systemd-analyze verify /etc/systemd/system/trivy-scan.service /etc/systemd/system/trivy-scan.timer
sudo systemctl daemon-reload
sudo systemctl enable --now trivy-scan.timer
systemctl list-timers --all | grep trivy
sudo systemctl cat trivy-scan.service trivy-scan.timer
```

For an immediate scan:

```bash
sudo systemctl start trivy-scan.service
sudo systemctl status trivy-scan.service --no-pager
sudo journalctl -u trivy-scan.service -n 30 --no-pager
```

- `daemon-reload`: re-read edited unit definitions.
- `enable --now`: enable timer after reboot and activate it immediately.
- `journalctl -u`: show log entries for one unit.
- `systemctl start trivy-scan.timer` starts the **schedule**, not necessarily a scan immediately.

![12 Scheduled Scan](screenshots/12-scheduled-scan.png)

*12-scheduled-scan.png — Earlier six-hour lab timer; the current configuration runs daily.*

![13 Journal Logs](screenshots/13-journal-logs.png)

*13-journal-logs.png — 13 Journal Logs.*


## 10. WEB-01 — Configure Falco runtime detection

**What?** Falco watches Linux runtime behavior using modern eBPF. **Why?** A vulnerability scan tells us what is vulnerable; Falco helps detect suspicious **actions**, such as PHP spawning a shell.

### Step 10.1 — Check kernel and install (fresh VM only)

```bash
uname -r
sysctl net.core.bpf_jit_enable 2>/dev/null || true

sudo apt-get install -y curl gnupg
curl -fsSL https://falco.org/repo/falcosecurity-packages.asc \
  | sudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg

echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" \
  | sudo tee /etc/apt/sources.list.d/falcosecurity.list

sudo apt-get update
sudo FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=modern_ebpf \
  apt-get install -y falco
```

Falco packages and installation variables can change. On the working VM, the service used was `falco-modern-bpf.service`. Consult [Falco installation docs](https://falco.org/docs/getting-started/installation/) on a fresh OS.

### Step 10.2 — Configure JSON output

```bash
sudo mkdir -p /var/log/falco
sudo nano /etc/falco/falco.yaml
```

Ensure these settings appear in your existing YAML **without duplicate keys**:

```yaml
json_output: true
file_output:
  enabled: true
  keep_alive: false
  filename: /var/log/falco/events.json
```

### Step 10.3 — Custom PHP shell rule

```bash
sudo install -m 0644 configs/web-01/falco_rules.local.yaml /etc/falco/falco_rules.local.yaml
```

The rule below is copied from [`configs/web-01/falco_rules.local.yaml`](configs/web-01/falco_rules.local.yaml). On an existing host, merge it with other local rules before restarting Falco.

```yaml
- rule: Shell Spawned by PHP Process
  desc: Detect shell execution initiated by PHP or Apache
  condition: >
    evt.type in (execve, execveat) and
    proc.name in (sh, bash, dash) and
    proc.pname in (php, php-fpm8.3, php-fpm8.4, php-cgi, apache2)
  output: >
    PHP shell execution detected
    (user=%user.name parent=%proc.pname
    process=%proc.name command=%proc.cmdline)
  priority: CRITICAL
  tags: [php, webserver, execution]
```

```bash
sudo falco --validate /etc/falco/falco_rules.local.yaml
sudo systemctl enable --now falco-modern-bpf.service
sudo systemctl restart falco-modern-bpf.service
sudo systemctl status falco-modern-bpf.service --no-pager
```

### Step 10.4 — Produce a safe, real detection

```bash
php -r 'system("id");'
sudo tail -n 3 /var/log/falco/events.json
```

The command asks PHP to launch a shell to run `id`. The checked-in rule named `Shell Spawned by PHP Process` should generate a `CRITICAL` event. This is **not** an exploit demonstration.

![14 Falco Events](screenshots/14-falco-events.png)

*14-falco-events.png — 14 Falco Events.*


## 11. WEB-01 — Configure Grafana Alloy log forwarding

**Question:** Do we have to point Alloy to the Falco and Trivy logs? **Yes.** Falco and Trivy write to their own local files; Alloy must be configured with the paths and destination.

### Step 11.1 — Install Alloy (fresh VM only)

```bash
sudo mkdir -p /etc/apt/keyrings
sudo wget -O /etc/apt/keyrings/grafana.asc \
  https://apt.grafana.com/gpg-full.key
sudo chmod 644 /etc/apt/keyrings/grafana.asc

echo 'deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main' \
  | sudo tee /etc/apt/sources.list.d/grafana.list
sudo apt-get update
sudo apt-get install -y alloy
```

### Step 11.2 — Append the log pipeline to Alloy's existing config

```bash
sudo cp /etc/alloy/config.alloy /etc/alloy/config.alloy.bak
sudo nano /etc/alloy/config.alloy
```

Append the contents of [`configs/web-01/alloy-security-logs.alloy`](configs/web-01/alloy-security-logs.alloy) to Alloy's existing config. Keep other exporter and scrape sections, and check for existing blocks with the same names:

```hcl
//
// SECURITY LOG COLLECTION
//

// 1. Discover the log files
local.file_match "security_logs" {
  path_targets = [
    {
      "__path__" = "/var/log/falco/events.json",
      "job"      = "falco",
      "host"     = "web-01",
    },
    {
      "__path__" = "/var/log/trivy/findings.log",
      "job"      = "trivy",
      "host"     = "web-01",
    },
  ]
}

// 2. Read log entries from both files
loki.source.file "security_logs" {
  targets    = local.file_match.security_logs.targets
  forward_to = [loki.process.security_logs.receiver]
}

// 3. Process and label Falco JSON events
loki.process "security_logs" {

  stage.match {
    selector = "{job=\"falco\"}"

    stage.json {
      expressions = {
        priority = "priority",
        rule     = "rule",
      }
    }

    stage.labels {
      values = {
        priority = "",
        rule     = "",
      }
    }
  }

  forward_to = [loki.write.monitor.receiver]
}

// 4. Send logs to Loki
loki.write "monitor" {
  endpoint {
    url = "http://172.16.0.3:3100/loki/api/v1/push"
  }
}
```

**Four Alloy components to remember:**

- `local.file_match`: identify the two input file paths and add `job`/`host` labels.
- `loki.source.file`: read the files as new lines are written.
- `loki.process`: extract `priority` and `rule` labels from Falco's JSON.
- `loki.write`: send entries to `http://172.16.0.3:3100/loki/api/v1/push`.

![15 Alloy Config](screenshots/15-alloy-config.png)

*15-alloy-config.png — 15 Alloy Config.*


### Step 11.3 — Give Alloy read access to the log files

```bash
# Run AFTER both files exist:
sudo apt-get install -y acl
sudo setfacl -m u:alloy:--x /var/log/falco
sudo setfacl -m u:alloy:r-- /var/log/falco/events.json
sudo setfacl -m u:alloy:--x /var/log/trivy
sudo setfacl -m u:alloy:r-- /var/log/trivy/findings.log

# Verify as the actual Alloy service user:
sudo -u alloy head -n 1 /var/log/falco/events.json
sudo -u alloy head -n 1 /var/log/trivy/findings.log
```

- `setfacl -m`: edit a POSIX access-control entry.
- `u:alloy:--x` on a **directory**: allow traversing the path.
- `u:alloy:r--` on a **file**: allow reading its contents.

![16 Alloy Permission](screenshots/16-alloy-permission.png)

*16-alloy-permission.png — 16 Alloy Permission.*


### Step 11.4 — Validate and restart Alloy

```bash
sudo alloy validate /etc/alloy/config.alloy
sudo systemctl enable --now alloy
sudo systemctl restart alloy
sudo systemctl status alloy --no-pager
sudo journalctl -u alloy -n 30 --no-pager
```

**Important:** Newly created or rotated log files may lose the file ACL. Recheck permissions after rotation or configure default ACLs/log rotation appropriately.

## 12. MONITOR — Set up Grafana data sources

Open Grafana through the lab's approved port-forwarding address or an authorized private connection to `monitor:3000`.

### Step 12.1 — Verify the containers

```bash
cd ~/security-monitoring/docker-compose
sudo docker compose ps
curl -s http://172.16.0.3:3100/ready
curl -s http://172.16.0.3:9090/-/ready
```

### Step 12.2 — Add both data sources in the Grafana UI

| Data source | Internal Grafana URL | Test |
|---|---|---|
| Prometheus | `http://prometheus:9090` | **Save & test** should succeed |
| Loki | `http://loki:3100` | **Save & test** should succeed |

**Why not `localhost:9090`?** Inside the Grafana container, `localhost` refers to **Grafana's own container**. Docker Compose provides service-name DNS: `prometheus` resolves to the Prometheus container.

### Step 12.3 — Confirm the metrics in Explore

Select **Prometheus** and run **one query at a time**:

```promql
up{job="web-01"}
```

Expected for a reachable exporter: `1`.

```promql
trivy_vulnerabilities{severity="HIGH"}
```

Shows the vulnerability metric published by your scan script.

### Step 12.4 — Confirm the logs in Explore

Select **Loki**:

```logql
{job="falco"}
```

```logql
{job="trivy"}
```

If a query returns no entries, widen the time range before editing configuration.

![17 A Prometheus Datasource](screenshots/17(a)-prometheus-datasource.png)

*17(a)-prometheus-datasource.png — 17 A Prometheus Datasource.*

![17 B Loki Datasource](screenshots/17(b)-loki-datasource.png)

*17(b)-loki-datasource.png — 17 B Loki Datasource.*

![18 Prometheus Explore](screenshots/18-prometheus-explore.png)

*18-prometheus-explore.png — 18 Prometheus Explore.*

![19 Loki Explore](screenshots/19-loki-explore.png)

*19-loki-explore.png — 19 Loki Explore.*


## 13. Build a small, informative Grafana dashboard

The captured dashboard has eight panels. Add a visualization for each query below and save it as **WEB-01 Security Overview**.

1. In Grafana, open **Dashboards → New → New dashboard → Add visualization**.
2. Select the indicated data source and visualization.
3. Paste the query, click **Apply**, and save the dashboard.

| Panel | Source | Visualization | Question answered |
|---|---|---|---|
| Total vulnerabilities | Prometheus | Stat | How many OS package findings were reported? |
| High + Critical | Prometheus | Stat | How many findings need priority review? |
| Fixable vulnerabilities | Prometheus | Stat | How many findings have a fixed version? |
| Last scan age | Prometheus | Stat (duration) | When was the last successful scan? |
| Vulnerabilities by severity | Prometheus | Bar gauge | How are findings distributed? |
| Vulnerability count over time | Prometheus | Time series | How did the total change across scans? |
| Recent Falco security events | Loki | Logs | Which suspicious processes ran? |
| Trivy findings log | Loki | Logs | Which HIGH and CRITICAL findings were recorded? |

**Total vulnerabilities**

```promql
sum(trivy_vulnerabilities{job="web-01"})
```

**High + Critical**

```promql
sum(trivy_vulnerabilities{job="web-01",severity=~"HIGH|CRITICAL"})
```

**Fixable vulnerabilities**

```promql
sum(trivy_fixable_vulnerabilities{job="web-01"})
```

**Last scan age**

```promql
time() - max(trivy_last_scan_timestamp_seconds{job="web-01"})
```

**Vulnerabilities by severity**

```promql
sum by (severity) (trivy_vulnerabilities{job="web-01"})
```

**Vulnerability count over time**

```promql
sum(trivy_vulnerabilities{job="web-01"})
```

**Recent Falco security events**

```logql
{job="falco",host="web-01"}
```

**Trivy findings log**

```logql
{job="trivy",host="web-01"}
```

For the Stat and Bar gauge panels, use instant queries. Use range queries for the time series and log panels. Set the scan-age unit to duration. Select **Last 15 minutes** and a **5s refresh** to see a fresh Falco event, then widen the range to inspect earlier Trivy findings. Grafana refreshes the displayed data; the [systemd timer](configs/web-01/trivy-scan.timer) or an explicit service start runs Trivy.

![20 Grafana Dashboard](screenshots/20-grafana-dashboard.png)

*20-grafana-dashboard.png — 20 Grafana Dashboard.*

## 14. Final live demonstration

### Test A — Falco detection appears in Grafana

1. Open the Falco Logs panel and set **Last 15 minutes**.
2. Run the harmless PHP command on `web-01`.
3. See the new JSON event locally, then see the matching event in Grafana.

**On WEB-01:**

```bash
php -r 'system("id");'
sudo tail -n 3 /var/log/falco/events.json
```

**In Grafana Loki Explore:**

```logql
{job="falco"} |= "Shell Spawned by PHP Process"
```

**Explain:** PHP spawned a shell → Falco detected it → Alloy forwarded the log → Loki stored it → Grafana displayed it.

![21 Falco End To End](screenshots/21-falco-end-to-end.png)

*21-falco-end-to-end.png — 21 Falco End To End.*


### Test B — Trivy scan updates Grafana freshness

1. Open the **Last scan age** panel.
2. Manually run the Trivy service on `web-01`.
3. After scan completion and the next scrape, the panel age should become small.

```bash
sudo systemctl start trivy-scan.service
sudo systemctl status trivy-scan.service --no-pager
sudo journalctl -u trivy-scan.service -n 20 --no-pager
curl -s localhost:9100/metrics | grep trivy_last_scan_timestamp_seconds
```

**Explain:** Trivy scanned packages → updated `trivy.prom` → Node Exporter exposed the new timestamp → Prometheus scraped it → Grafana showed a fresher scan.

**Note:** Vulnerability counts might stay identical after a successful rescan. A changed timestamp demonstrates scan freshness more reliably.

![22 Trivy End To End](screenshots/22-trivy-end-to-end.png)

*22-trivy-end-to-end.png — 22 Trivy End To End.*


## 15. What went wrong: troubleshooting journal

These are the **real classes of problems encountered in this build**, not imaginary troubleshooting cases.

| Where | Symptom | Cause | Fix and proof |
|---|---|---|---|
| MONITOR / Docker | `permission denied` on `/var/run/docker.sock` | Linux user lacked Docker daemon permission | Use `sudo docker ...`; confirm `sudo docker ps` works. Docker group membership is high privilege. |
| MONITOR / Docker | `newgrp: command not found` | Utility missing in lab image | Used `sudo docker` rather than depending on `newgrp`. |
| MONITOR / Docker APT | Repository `.sources` parse failure | Malformed Deb822 source entry | Correct fields, re-run `apt-get update`. |
| MONITOR / Loki | Config path **is a directory** | Wrong bind mount relative path | With Compose in `docker-compose/`, use `../loki/loki-config.yaml` and `../prometheus/prometheus.yml`; run `test -f` on both sources **before** `docker compose up`. (The original error occurred before this folder reorganization.) |
| MONITOR / Loki | `nnauth_enabled` is unknown | Misspelled YAML field | Correct to `auth_enabled`; check logs and readiness. |
| MONITOR / Loki | `/ready` briefly returned **503** | Ingester startup grace interval | Check logs, retry after startup completes; avoid unnecessary config changes. |
| MONITOR / Compose | Invalid YAML / wrong `grafana:` indentation | Inconsistent indentation under `services:` | Align all service keys; `docker compose config -q`. |
| WEB-01 / Trivy | systemd exit `203/EXEC` | Script had a blank line before the shebang | Put `#!/usr/bin/env bash` on the **first line**, `chmod +x`, rerun. |
| WEB-01 / Alloy | Could not read Falco JSON log | Restrictive root-owned directory/file permissions | Set ACLs; prove access using `sudo -u alloy head ...`. |
| MONITOR / Grafana | Data source could not connect | `localhost` used from inside Grafana container | Use Docker DNS: `http://loki:3100`, `http://prometheus:9090`. |
| Any / Trivy | Counts don't change after rescan | Same packages/results, or stale metric file | Check service journal and new scan timestamp before assuming a failure. |

### Useful troubleshooting commands

**On WEB-01:**

```bash
sudo journalctl -u trivy-scan.service -n 40 --no-pager
sudo journalctl -u falco-modern-bpf.service -n 40 --no-pager
sudo journalctl -u alloy -n 40 --no-pager
sudo systemctl status prometheus-node-exporter --no-pager
```

**On MONITOR:**

```bash
cd ~/security-monitoring/docker-compose
sudo docker compose ps
sudo docker compose logs --tail=50 loki
sudo docker compose logs --tail=50 prometheus
sudo docker compose logs --tail=50 grafana
```

See the [service journal](screenshots/13-journal-logs.png) for completed Trivy scans.


## 16. How to debug any break in this architecture

**Rule: start where data is produced and follow each hop. Don't change several components at once.**

**If vulnerability metrics are missing:**

```text
Trivy service → trivy.prom → Node Exporter /metrics → Prometheus → Grafana
```

**If a Falco alert is missing:**

```text
PHP test → events.json → Alloy ACL → Alloy journal → Loki Explore → Grafana
```

**If Grafana is inaccessible:**

```text
Docker service → docker compose ps → backend readiness → Grafana data sources
```

## 17. Quick revision: command meanings

| Command | Remember it as... |
|---|---|
| `sudo` | Run with elevated permissions when needed |
| `systemctl start NAME` | Activate a unit **now** |
| `systemctl enable NAME` | Enable a unit for boot activation |
| `systemctl enable --now NAME` | Enable **and** start now |
| `systemctl daemon-reload` | Re-read changed systemd unit files |
| `systemctl cat NAME` | Show the loaded unit definition and drop-ins |
| `journalctl -u NAME -n 30` | Show recent logs for one unit |
| `curl -s URL` | Fetch URL with minimal progress output |
| `| grep PATTERN` | Filter previous command's output |
| `mkdir -p DIR` | Create a directory and missing parents |
| `chmod +x FILE` | Mark file executable |
| `ss -lntp` | Show listening TCP ports and owning processes |
| `ip -br addr` | Show concise IP/interface information |
| `docker compose config -q` | Validate Compose configuration |
| `docker compose up -d` | Start the Compose stack in background |
| `docker compose ps` | Show container state |
| `sudo -u alloy CMD` | Test file access as Alloy's own Linux user |

**Example, broken down:**

```bash
curl -s http://localhost:9100/metrics | grep '^trivy_'
```

- `curl`: request an HTTP resource.
- `-s`: suppress progress meter.
- `localhost:9100/metrics`: Node Exporter's metrics endpoint on the same server.
- `|`: pass the output to the next command.
- `grep '^trivy_'`: keep only lines beginning with `trivy_`.

## 18. Screenshot index

The 23 lab captures are embedded beside the steps they document. The architecture illustration is [`01-architecture-diagram.png`](diagrams/01-architecture-diagram.png).

| Capture | File |
|---|---|
| 02 Web 01 Baseline | [02-web-01-baseline.png](screenshots/02-web-01-baseline.png) |
| 03 Monitor Baseline | [03-monitor-baseline.png](screenshots/03-monitor-baseline.png) |
| 04 Connectivity | [04-connectivity.png](screenshots/04-connectivity.png) |
| 05 Docker Compose | [05-docker-compose.png](screenshots/05-docker-compose.png) |
| 06 Loki Ready | [06-loki-ready.png](screenshots/06-loki-ready.png) |
| 07(A) Prometheus Config | [07(a)-prometheus-config.png](screenshots/07(a)-prometheus-config.png) |
| 07(B) Prometheus Target | [07(b)-prometheus-target.png](screenshots/07(b)-prometheus-target.png) |
| 08 Compose | [08-compose.png](screenshots/08-compose.png) |
| 09 Node Exporter From Monitor | [09-node-exporter-from-monitor.png](screenshots/09-node-exporter-from-monitor.png) |
| 10 Trivy Scan | [10-trivy-scan.png](screenshots/10-trivy-scan.png) |
| 11 Metric | [11-metric.png](screenshots/11-metric.png) |
| 12 Scheduled Scan | [12-scheduled-scan.png](screenshots/12-scheduled-scan.png) |
| 13 Journal Logs | [13-journal-logs.png](screenshots/13-journal-logs.png) |
| 14 Falco Events | [14-falco-events.png](screenshots/14-falco-events.png) |
| 15 Alloy Config | [15-alloy-config.png](screenshots/15-alloy-config.png) |
| 16 Alloy Permission | [16-alloy-permission.png](screenshots/16-alloy-permission.png) |
| 17(A) Prometheus Datasource | [17(a)-prometheus-datasource.png](screenshots/17(a)-prometheus-datasource.png) |
| 17(B) Loki Datasource | [17(b)-loki-datasource.png](screenshots/17(b)-loki-datasource.png) |
| 18 Prometheus Explore | [18-prometheus-explore.png](screenshots/18-prometheus-explore.png) |
| 19 Loki Explore | [19-loki-explore.png](screenshots/19-loki-explore.png) |
| 20 Grafana Dashboard | [20-grafana-dashboard.png](screenshots/20-grafana-dashboard.png) |
| 21 Falco End To End | [21-falco-end-to-end.png](screenshots/21-falco-end-to-end.png) |
| 22 Trivy End To End | [22-trivy-end-to-end.png](screenshots/22-trivy-end-to-end.png) |

See [screenshot notes](screenshots/README.md) for capture guidance.

## 19. How to put this project on GitHub

This repository layout keeps the tutorial and runnable example files together:

```text
security-monitoring-github/
├── README.md
├── Security_Monitoring_GitHub_Guide.html
├── docs/
│   ├── QUICK_REFERENCE.md
│   └── print.css
├── diagrams/
│   ├── 01-architecture-diagram.png
│   └── architecture.mmd
├── configs/
│   ├── monitor/
│   │   ├── docker-compose/compose.yaml
│   │   ├── loki/loki-config.yaml
│   │   └── prometheus/prometheus.yml
│   └── web-01/
│       ├── trivy-textfile.sh
│       ├── trivy-scan.service
│       ├── trivy-scan.timer
│       ├── falco_rules.local.yaml
│       └── alloy-security-logs.alloy
└── screenshots/
    ├── README.md
    └── *.png
```

### Publish (from the extracted project folder)

```bash
git init
git add .
git commit -m "docs: add two-VM security monitoring setup guide"
git branch -M main

# Create an empty GitHub repository first; then replace the URL:
git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
git push -u origin main
```

**Important:** The current files are **lab examples**, not secure multi-tenant production configuration. The `configs/` files are included for study and re-creation. Before publishing, compare them with your live files and verify that none contain secrets.

## 20. Limits and next improvements

**What this deployment demonstrates:** One monitored Ubuntu server, a separate centralized monitoring server, periodic OS vulnerability scanning, Falco runtime events, collected logs, stored metrics, and Grafana investigation.

**What you would change for production:**

- Protect Loki, Prometheus and Grafana with network isolation, authentication, HTTPS/TLS, and least-privilege access.
- Design durable storage/backups, retention, log rotation, and reliable permissions for rotated files.
- Add alerting for critical runtime detections, exporter outages, and stale vulnerability scans.
- Add more monitored hosts with distinct `host`/environment labels; automate agent installation (Ansible) and server provisioning (Terraform).
- Document the real running configurations as evidence before promoting any example to production.

---

## Official reference documentation

- [Docker Engine on Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
- [Trivy installation](https://trivy.dev/docs/latest/getting-started/installation/)
- [Trivy root filesystem scan](https://trivy.dev/docs/latest/target/rootfs/)
- [Falco installation](https://falco.org/docs/getting-started/installation/)
- [Grafana Alloy for Linux](https://grafana.com/docs/alloy/latest/set-up/install/linux/)
- [Alloy file source](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.source.file/)
- [Prometheus Node Exporter](https://github.com/prometheus/node_exporter)
- [Grafana Loki documentation](https://grafana.com/docs/loki/latest/)

