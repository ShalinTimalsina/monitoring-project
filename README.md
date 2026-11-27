# Centralized Security Monitoring — Two-VM Step-by-Step Guide

Build a complete, working Linux security monitoring lab from scratch using two Ubuntu virtual machines: one **monitored server (`web-01`)** that scans for vulnerabilities and detects suspicious runtime behavior, and one **central monitoring server (`monitor`)** that collects, stores, and visualizes everything in Grafana.

> **How to use this guide:** Follow the sections in order from top to bottom. Every step tells you **which VM to run commands on**, explains **why** you are doing it, walks you through **creating every folder and configuration file from scratch**, and shows you **how to verify** each piece before moving on.
>
> **IP addresses in this guide:** `web-01` uses `172.16.0.2` and `monitor` uses `172.16.0.3`. If your lab VMs use different IP addresses, replace them with your own throughout the commands and config files.

---

## Table of Contents

1. [Core Concepts: How Security Monitoring Works](#1-core-concepts-how-security-monitoring-works)
2. [Architecture Overview](#2-architecture-overview)
3. [Prerequisites & Network Layout](#3-prerequisites--network-layout)
4. [MONITOR — Install Docker and Docker Compose](#4-monitor--install-docker-and-docker-compose)
5. [MONITOR — Create and Start Loki, Prometheus, and Grafana](#5-monitor--create-and-start-loki-prometheus-and-grafana)
6. [WEB-01 — Install PHP and Prometheus Node Exporter](#6-web-01--install-php-and-prometheus-node-exporter)
7. [WEB-01 — Install Trivy and Run Your First Scan](#7-web-01--install-trivy-and-run-your-first-scan)
8. [WEB-01 — Export Trivy Scans as Metrics and Logs](#8-web-01--export-trivy-scans-as-metrics-and-logs)
9. [WEB-01 — Automate Scans with a systemd Service and Timer](#9-web-01--automate-scans-with-a-systemd-service-and-timer)
10. [WEB-01 — Install Falco and Create a Custom Detection Rule](#10-web-01--install-falco-and-create-a-custom-detection-rule)
11. [WEB-01 — Install and Configure Grafana Alloy to Ship Logs](#11-web-01--install-and-configure-grafana-alloy-to-ship-logs)
12. [MONITOR — Connect Grafana to Prometheus and Loki](#12-monitor--connect-grafana-to-prometheus-and-loki)
13. [MONITOR — Build the Security Overview Dashboard](#13-monitor--build-the-security-overview-dashboard)
14. [End-to-End Verification: Live Security Tests](#14-end-to-end-verification-live-security-tests)
15. [Troubleshooting Guide & Debugging Playbook](#15-troubleshooting-guide--debugging-playbook)
16. [Command Cheat Sheet](#16-command-cheat-sheet)
17. [Repository Reference & Screenshot Index](#17-repository-reference--screenshot-index)
18. [Lab Limitations & Next Steps for Production](#18-lab-limitations--next-steps-for-production)

---

## 1. Core Concepts: How Security Monitoring Works

### The problem we are solving

When you manage even a handful of Linux servers, logging into each machine over SSH to check for outdated packages, known vulnerabilities, and suspicious processes is slow and error-prone. A **centralized security monitoring stack** solves this by collecting security signals automatically from your servers and bringing them into one searchable dashboard.

### Two types of security detection

Real-world host security combines two different lenses — this lab builds both:

1. **Vulnerability scanning (static) — Trivy**
    - Checks the operating-system packages installed on the server against public CVE (Common Vulnerabilities and Exposures) databases.
    - Answers: *"What known weaknesses currently exist on this machine?"*
    - Note: A CVE finding means a vulnerable package version is installed — it does **not** mean an attacker has exploited it.

2. **Runtime threat detection (dynamic) — Falco**
    - Watches live Linux kernel events (system calls) as programs execute.
    - Answers: *"Did something suspicious just happen right now?"* — for example, a PHP web process unexpectedly launching a system shell (`sh` or `bash`).

### Two types of telemetry data

To visualize both scanners cleanly, our stack separates **numbers** from **detailed text events**:

| Data type | What it looks like | Collected by | Stored in | Queried with |
|---|---|---|---|---|
| **Metrics** | Numbers tracked over time (e.g., `140` HIGH vulnerabilities, scan timestamp) | **Node Exporter** | **Prometheus** | PromQL |
| **Logs** | Detailed JSON event lines (e.g., which CVE, which user spawned a shell) | **Grafana Alloy** | **Loki** | LogQL |

**Grafana** sits on top of both databases so you can view counts, trends, and raw security alerts side by side in one dashboard.

> **Scope of this lab:** This guide focuses on **visibility, detection, and centralized dashboards**. It does not perform automatic package patching, automatic intrusion blocking, or production TLS/authentication hardening (see [Section 18](#18-lab-limitations--next-steps-for-production)).

---

## 2. Architecture Overview

![Two-VM centralized security monitoring architecture](diagrams/01-architecture-diagram.png)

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

### Pull vs. Push: the two pipelines to remember

Understanding **which machine initiates each connection** makes networking and troubleshooting much easier:

**1. Metrics pipeline — Prometheus pulls from `web-01`:**

```text
Trivy script ──▶ trivy.prom ──▶ Node Exporter (web-01:9100)
                                          ▲
                         Prometheus HTTP GET /metrics (every 15s)
                                          │
                                  Prometheus (monitor:9090) ◀── Grafana
```

**2. Logs pipeline — Alloy pushes to `monitor`:**

```text
Falco ──▶ /var/log/falco/events.json ──┐
                                       ├──▶ Grafana Alloy (web-01) ──HTTP POST──▶ Loki (monitor:3100) ◀── Grafana
Trivy ──▶ /var/log/trivy/findings.log ─┘
```

- **Prometheus pulls:** Every 15 seconds, Prometheus reaches out to `web-01:9100/metrics` and scrapes all numeric metrics.
- **Alloy pushes:** Whenever Falco or Trivy appends a new line to its log file, Alloy reads it and sends it over HTTP to `monitor:3100`.
- **Grafana queries:** Grafana never scans `web-01` directly — it only queries Prometheus and Loki inside Docker.

---

## 3. Prerequisites & Network Layout

### What you need before starting

- Two **Ubuntu Linux** VMs on a shared private network (with `sudo` privileges and outbound internet access to download packages and Docker images).
- A browser on your workstation that can reach Grafana on `monitor` port `3000` (directly over the lab network or through an SSH tunnel / lab proxy).

### Lab servers and network ports

| Server | Lab IP | Role & installed components |
|---|---|---|
| `web-01` | `172.16.0.2` | Monitored host: PHP, Node Exporter, Trivy, systemd timer, Falco, Grafana Alloy |
| `monitor` | `172.16.0.3` | Central monitoring stack: Docker Compose running Loki, Prometheus, and Grafana |

| Port | Direction | Purpose |
|---|---|---|
| TCP `9100` | `monitor` → `web-01` | Prometheus scrapes Node Exporter `/metrics` |
| TCP `3100` | `web-01` → `monitor` | Grafana Alloy pushes logs to Loki |
| TCP `3000` | Your browser → `monitor` | Access the Grafana web interface |
| Internal Docker DNS | Grafana → `prometheus:9090` & `loki:3100` | Grafana queries Prometheus and Loki inside Docker |

### Step 3.1 — Verify system details on both VMs

> **Run on:** `web-01` and `monitor`

Before installing anything, confirm each VM's hostname, Ubuntu version, Linux kernel, IP address, routing table, and user account:

```bash
hostname
cat /etc/os-release
uname -r
ip -br addr
ip route
id
```

`uname -r` matters later: Falco's `modern_ebpf` driver needs a modern kernel (5.8+). `ip -br addr` confirms each VM's private IP.

![Baseline system check on web-01 showing Ubuntu release, kernel, IP 172.16.0.2, and sudo group](screenshots/02-web-01-baseline.png)

*Baseline check on `web-01` (`172.16.0.2`).*

![Baseline system check on monitor showing Ubuntu release, kernel, IP 172.16.0.3, and sudo group](screenshots/03-monitor-baseline.png)

*Baseline check on `monitor` (`172.16.0.3`).*

### Step 3.2 — Install essential command-line tools on both VMs

> **Run on:** `web-01` and `monitor`

Update the APT package list and install the utilities this guide relies on:

```bash
sudo apt-get update
sudo apt-get install -y curl wget ca-certificates gnupg jq acl
```

`jq` parses Trivy's JSON output, and `acl` provides `setfacl`, which Alloy needs to read root-owned log files.

### Step 3.3 — Test private network connectivity

> **Run on:** `web-01` (`172.16.0.2`)

Confirm that `web-01` can reach `monitor` across the private network:

```bash
ping -c 3 172.16.0.3
```

If ICMP is filtered in your lab, the `curl` check against Loki in [Step 5.5](#step-55--validate-paths-and-start-the-monitoring-stack) is the more reliable test.

![Successful ping from web-01 to monitor at 172.16.0.3 with 0% packet loss](screenshots/04-connectivity.png)

*Verifying basic network reachability from `web-01` to `monitor`.*

---

## 4. MONITOR — Install Docker and Docker Compose

> **Run on:** `monitor` (`172.16.0.3`)

**Why Docker?** Instead of installing and maintaining Loki, Prometheus, and Grafana directly on the host OS, Docker runs each tool inside an isolated container with its own pinned version. **Docker Compose** lets us describe all three containers in one file (`compose.yaml`) and start, stop, or inspect them together with a single command.

### Step 4.1 — Add Docker's official Ubuntu APT repository

First, create the keyring directory and download Docker's GPG signing key so Ubuntu can verify Docker packages:

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
```

Next, create the APT source file `/etc/apt/sources.list.d/docker.sources` pointing to Docker's official repository for your Ubuntu release and CPU architecture, then install Docker Engine and the Compose plugin:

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

> **Note:** The `tee ... <<EOF` block automatically detects your Ubuntu codename and architecture (`amd64`/`arm64`) and writes `/etc/apt/sources.list.d/docker.sources` in Ubuntu's Deb822 format. If Ubuntu updates its Docker packaging in the future, check the [official Docker Ubuntu installation guide](https://docs.docker.com/engine/install/ubuntu/).

### Step 4.2 — Start and test Docker

Enable Docker to start automatically on boot, start it immediately, and run the built-in `hello-world` test container:

```bash
sudo systemctl enable --now docker
sudo docker --version
sudo docker compose version
sudo docker run --rm hello-world
```

This guide uses `sudo docker` throughout because the lab user is not in the `docker` group (membership in that group is effectively root access).

You should see `Hello from Docker!` in the output.

![Docker and Docker Compose versions and successful hello-world container run on monitor](screenshots/05-docker-compose.png)

*Confirming Docker Engine and the Docker Compose plugin work on `monitor`.*

---

## 5. MONITOR — Create and Start Loki, Prometheus, and Grafana

> **Run on:** `monitor` (`172.16.0.3`)

In this section, you will create a clean folder layout for your monitoring stack, write each configuration file from scratch, and start all three containers together.

### Step 5.1 — Create the monitoring directory structure

Create one parent folder (`~/security-monitoring`) with three sibling subfolders — one for Docker Compose, one for Loki's config, and one for Prometheus's config:

```bash
mkdir -p ~/security-monitoring/docker-compose
mkdir -p ~/security-monitoring/loki
mkdir -p ~/security-monitoring/prometheus
```

When you finish Steps 5.2–5.4, your folder tree will look like this:

```text
~/security-monitoring/
├── docker-compose/
│   └── compose.yaml
├── loki/
│   └── loki-config.yaml
└── prometheus/
    └── prometheus.yml
```

**Why keep `compose.yaml` in its own subfolder?**
It keeps orchestration (`compose.yaml`) neatly separated from each application's settings. Just remember one key Docker Compose rule: **relative file paths inside `compose.yaml` are resolved from the directory containing `compose.yaml`**. Because `compose.yaml` sits inside `docker-compose/`, we use `../` (go up one level to `security-monitoring/`) to reference `../loki/loki-config.yaml` and `../prometheus/prometheus.yml`.

### Step 5.2 — Create the Loki configuration file

Create `loki-config.yaml`:

```bash
nano ~/security-monitoring/loki/loki-config.yaml
```

Add the following configuration:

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

**What this configuration does:**
- `auth_enabled: false`: Disables multi-tenant HTTP authentication headers — convenient for a private lab (never leave this exposed directly to the internet).
- `http_listen_port: 3100`: Tells Loki to listen for incoming logs and Grafana queries on TCP port `3100`.
- `common.storage.filesystem`: Stores log chunks and indexes on local container disk under `/loki` (which Docker will persist in a named volume so logs survive container restarts).
- `replication_factor: 1` and `store: inmemory`: Configures Loki as a single-node instance rather than a multi-server cluster.
- `schema_config`: Uses Loki's modern `tsdb` index format (`schema: v13`) rotated every 24 hours.
- `analytics.reporting_enabled: false`: Disables anonymous usage telemetry.

### Step 5.3 — Create the Prometheus configuration file

Create `prometheus.yml`:

```bash
nano ~/security-monitoring/prometheus/prometheus.yml
```

Add the following configuration (substituting your `web-01` IP if different):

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

**What this configuration does:**
- `scrape_interval: 15s`: Prometheus fetches fresh metrics from every target every 15 seconds.
- `evaluation_interval: 15s`: How often Prometheus evaluates recording or alerting rules.
- `job_name: "web-01"`: Attaches the label `job="web-01"` to every metric scraped from this target, which makes querying in Grafana clean and readable.
- `targets: ["172.16.0.2:9100"]`: Tells Prometheus to make an HTTP GET request to `http://172.16.0.2:9100/metrics`.

> **Note:** We have not installed Node Exporter on `web-01` yet, so Prometheus will temporarily report `web-01` as `DOWN` until you complete [Section 6](#6-web-01--install-php-and-prometheus-node-exporter). That is completely expected!

### Step 5.4 — Create the Docker Compose file

Create `compose.yaml`:

```bash
nano ~/security-monitoring/docker-compose/compose.yaml
```

Add the following configuration (substituting your `monitor` IP `172.16.0.3` if different):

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

**Key Docker Compose concepts explained:**
- `image:` pins exact versions (`loki:3.7.0`, `prometheus:v3.7.3`, `grafana:12.3.1`) so your lab behaves predictably instead of breaking when a `:latest` image changes.
- `ports: ["172.16.0.3:3000:3000"]` follows the format **`HOST_IP:HOST_PORT:CONTAINER_PORT`**. Binding explicitly to the private IP `172.16.0.3` avoids exposing ports on unrelated network interfaces.
- **Bind mounts vs. named volumes:**
    - `../loki/loki-config.yaml:/etc/loki/config.yaml:ro` is a **file bind mount**: it maps a specific file on your Ubuntu host into the container as read-only (`:ro`). The same applies to `../prometheus/prometheus.yml`.
    - `loki-data:/loki`, `prometheus-data:/prometheus`, and `grafana-data:/var/lib/grafana` are **Docker named volumes**: Docker manages these storage areas automatically so your logs, metrics, and Grafana dashboards persist across restarts and upgrades.
- `--storage.tsdb.retention.time=15d` tells Prometheus to keep 15 days of metric history.
- `restart: unless-stopped` automatically restarts containers if they crash or after a VM reboot.
- `depends_on` ensures Docker starts `prometheus` and `loki` before starting `grafana`.

### Step 5.5 — Validate paths and start the monitoring stack

Move into the `docker-compose` folder and verify that both configuration files exist **before** starting Docker Compose.

> **Why verify first?** If you misspell a bind-mount file path, Docker silently creates an empty **directory** at that path on the host. The container then crashes with `"is a directory"` when trying to read a YAML file!

```bash
cd ~/security-monitoring/docker-compose

# Confirm both relative config paths resolve to regular files:
realpath ../loki/loki-config.yaml
realpath ../prometheus/prometheus.yml
test -f ../loki/loki-config.yaml && echo "OK: Loki config file exists"
test -f ../prometheus/prometheus.yml && echo "OK: Prometheus config file exists"

# Validate YAML syntax without printing the whole file:
sudo docker compose config -q

# Download images and start all three containers in the background:
sudo docker compose up -d

# Check container status:
sudo docker compose ps
```

Now verify that Loki and Prometheus are ready to accept HTTP traffic:

```bash
curl -i http://172.16.0.3:3100/ready
curl -i http://172.16.0.3:9090/-/ready
```

Both endpoints should return `HTTP/1.1 200 OK` (`ready` for Loki, `Prometheus Server is Ready.` for Prometheus).

> **Tip:** Right after Loki starts for the first time, `/ready` may return `503 Service Unavailable` for ~15 seconds while its ingester warms up. Wait a few seconds and run `curl -i http://172.16.0.3:3100/ready` again.

**Quick cross-VM check — run on `web-01`:** Verify that `web-01` can reach Loki over port `3100`:

```bash
curl -i --connect-timeout 5 http://172.16.0.3:3100/ready
```

If any container fails to start on `monitor`, check its logs from `~/security-monitoring/docker-compose`:

```bash
sudo docker compose logs --tail=50 loki
sudo docker compose logs --tail=50 prometheus
sudo docker compose logs --tail=50 grafana
```

![Loki /ready endpoint returning HTTP 200 OK on monitor](screenshots/06-loki-ready.png)

*Loki responding with `HTTP/1.1 200 OK` and `ready` on port `3100`.*

![Folder layout and docker compose ps showing grafana, loki, and prometheus containers Up](screenshots/08-compose.png)

*All three containers (`grafana`, `loki`, `prometheus`) running cleanly in `~/security-monitoring/docker-compose`.*

![Prometheus configuration file and sample Node Exporter metrics](screenshots/07(a)-prometheus-config.png)

*Prometheus scrape configuration pointing to `172.16.0.2:9100` (metrics will flow once Step 6 finishes).*

![Prometheus Target health UI showing web-01 endpoint in UP state](screenshots/07(b)-prometheus-target.png)

*Prometheus **Status → Target health** (`http://172.16.0.3:9090`). This target turns **UP** right after you install Node Exporter on `web-01` in the next section.*

---

## 6. WEB-01 — Install PHP and Prometheus Node Exporter

> **Run on:** `web-01` (`172.16.0.2`)

Now switch to `web-01`. First, we install two things:
- **PHP (`php-cli`, `php-fpm`):** Gives us realistic web-server packages for Trivy to inventory and lets us safely test Falco's *"PHP spawning a shell"* rule later.
- **Prometheus Node Exporter:** A lightweight Linux service that publishes CPU, memory, disk, and network metrics on TCP port `9100`. Crucially, its **textfile collector** automatically reads any custom `.prom` metric file we drop into `/var/lib/prometheus/node-exporter/` — which is how we will feed Trivy scan results into Prometheus.

### Step 6.1 — Install PHP and start Node Exporter

```bash
sudo apt-get update
sudo apt-get install -y php-cli php-fpm jq prometheus-node-exporter
php -v
sudo systemctl enable --now prometheus-node-exporter
sudo systemctl status prometheus-node-exporter --no-pager
```

Confirm the status output shows `active (running)`.

### Step 6.2 — Enable the Node Exporter textfile collector

Create the directory where our Trivy script will save its `.prom` metrics file:

```bash
sudo mkdir -p /var/lib/prometheus/node-exporter
```

Check whether Node Exporter is already running with `--collector.textfile.directory=/var/lib/prometheus/node-exporter`:

```bash
ps -ef | grep '[n]ode_exporter'
```

Set the textfile collector directory in Node Exporter's defaults file:

```bash
sudo nano /etc/default/prometheus-node-exporter
```

Make sure `ARGS` includes `--collector.textfile.directory=/var/lib/prometheus/node-exporter` (if `ARGS` already has other flags, keep them inside the quotes and append this flag separated by a space):

```bash
ARGS="--collector.textfile.directory=/var/lib/prometheus/node-exporter"
```

Restart Node Exporter and verify it is listening on port `9100` and serving metrics locally:

```bash
sudo systemctl restart prometheus-node-exporter
curl -s http://127.0.0.1:9100/metrics | head -n 12
sudo ss -lntp | grep :9100
```

### Step 6.3 — Verify metrics from `monitor`

> **Run on:** `monitor` (`172.16.0.3`)

Confirm that `monitor` can scrape `web-01` across the private network:

```bash
curl -s http://172.16.0.2:9100/metrics | head
```

You should see Prometheus metric lines starting with `# HELP` and `# TYPE`. Within 15 seconds, Prometheus (`http://172.16.0.3:9090` → **Status → Target health**) will automatically transition `web-01` from `DOWN` to **`UP`**.

![Curling web-01 Node Exporter metrics from monitor over port 9100](screenshots/09-node-exporter-from-monitor.png)

*Confirming `monitor` can pull `/metrics` from `web-01:9100`.*

---

## 7. WEB-01 — Install Trivy and Run Your First Scan

> **Run on:** `web-01` (`172.16.0.2`)

**What is Trivy?** Trivy is an open-source vulnerability scanner maintained by Aqua Security. When run in `rootfs` mode on a Linux server, it inspects the system's OS package database (dpkg/APT on Ubuntu) and compares installed versions against an up-to-date vulnerability database.

### Step 7.1 — Add Trivy's repository and install Trivy

Download Trivy's GPG key, register its APT repository, and install the `trivy` package:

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

> **Note:** If Aqua Security ever moves its APT repository URL, follow the latest instructions in the [official Trivy installation documentation](https://trivy.dev/docs/latest/getting-started/installation/).

### Step 7.2 — Run your first manual vulnerability scan

Before automating anything, run Trivy manually with human-readable table output so you can see what it discovers on `web-01`:

```bash
sudo trivy rootfs / --pkg-types os --scanners vuln --format table
```

**Flag breakdown:**
- `rootfs /`: Scan the server's root filesystem (`/`).
- `--pkg-types os`: Check operating-system packages managed by Ubuntu/APT.
- `--scanners vuln`: Look for known CVE vulnerabilities.
- `--format table`: Display results as an easy-to-read terminal table.

*(The first run downloads Trivy's vulnerability database, which takes a moment. Subsequent scans are much faster.)*

![Terminal table output from Trivy scanning OS packages on web-01](screenshots/10-trivy-scan.png)

*First manual Trivy OS-package vulnerability scan on `web-01`.*

---

## 8. WEB-01 — Export Trivy Scans as Metrics and Logs

> **Run on:** `web-01` (`172.16.0.2`)

Trivy's terminal table is great for a human, but monitoring tools need structured formats:
- **Prometheus** expects plain-text `.prom` metric lines (numeric gauges).
- **Loki** works best with one JSON log object per line (JSON Lines) so individual CVE findings are searchable.

We will write a single Bash script (`/usr/local/bin/trivy-textfile.sh`) that runs Trivy once in JSON mode and converts the results into **both** outputs:

```text
Trivy rootfs scan (JSON)
  ├──▶ /var/lib/prometheus/node-exporter/trivy.prom  ──▶ Node Exporter ──▶ Prometheus
  └──▶ /var/log/trivy/findings.log                   ──▶ Grafana Alloy ──▶ Loki
```

### Step 8.1 — Create the scanning and export script

Create `/usr/local/bin/trivy-textfile.sh`:

```bash
sudo nano /usr/local/bin/trivy-textfile.sh
```

Add the exact script below. **Important:** Make sure `#!/usr/bin/env bash` is on **line 1** with **no blank line above it** (otherwise `systemd` will fail with exit status `203/EXEC` in Section 9):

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

Make the script executable:

```bash
sudo chmod +x /usr/local/bin/trivy-textfile.sh
```

**How the script works:**
- `set -euo pipefail`: Defensive Bash mode — immediately stop if any command fails (`-e`), if an undefined variable is used (`-u`), or if any stage inside a pipe fails (`-o pipefail`).
- `mktemp` + `trap ... EXIT`: Creates safe temporary workspace files and guarantees they are cleaned up automatically when the script exits, even on errors.
- `--skip-dirs /proc,/sys,/dev,/run`: Avoids wasting time walking Linux virtual filesystems.
- `jq -r ...`: Extracts counts of total and fixable vulnerabilities by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`) plus info series for HIGH/CRITICAL findings, formatted in Prometheus text exposition syntax (`# HELP`, `# TYPE`, `metric_name{label="value"} number`).
- `dpkg-query` + `awk`: Records installed `php*` package versions as `host_package_info` metrics.
- `trivy_last_scan_timestamp_seconds $(date +%s)`: Saves the Unix timestamp of the completed scan so Grafana can compute **"Last scan age"**.
- `jq -c ... >> "$LOG_DIR/findings.log"`: Appends compact one-line JSON records for every HIGH and CRITICAL CVE so Alloy can ship them to Loki.
- `chmod 644 "$TMP"` followed by `mv "$TMP" "$OUT_DIR/trivy.prom"`: Writes the complete file first and **atomically renames** it into place. That ensures Node Exporter never reads a half-written file mid-scrape.

### Step 8.2 — Run the script and verify both outputs

Execute the script manually once and confirm that both the `.prom` metrics and the JSON findings log were generated:

```bash
sudo /usr/local/bin/trivy-textfile.sh

# Verify the Loki findings log and Prometheus textfile exist:
sudo ls -lh /var/log/trivy/findings.log
sudo head -n 20 /var/lib/prometheus/node-exporter/trivy.prom

# Confirm Node Exporter is actively serving the new trivy_* metrics:
curl -s http://localhost:9100/metrics | grep '^trivy_'
```

**Expected result:** You should see metrics such as `trivy_vulnerabilities{severity="HIGH"}`, `trivy_fixable_vulnerabilities{severity="CRITICAL"}`, and `trivy_last_scan_timestamp_seconds`. *(A value of `0` for a severity is valid if your OS has no findings in that category.)*

![Node Exporter metrics output displaying trivy_vulnerabilities and trivy_last_scan_timestamp_seconds](screenshots/11-metric.png)

*Verifying that Node Exporter exposes the custom `trivy_*` metrics generated by `/usr/local/bin/trivy-textfile.sh`.*

---

## 9. WEB-01 — Automate Scans with a systemd Service and Timer

> **Run on:** `web-01` (`172.16.0.2`)

Running the scan manually works for testing, but a real security server should scan automatically on a schedule. On modern Ubuntu systems, **`systemd` services and timers** are the cleanest way to schedule tasks:
- A **`.service` unit** defines **what** runs (`/usr/local/bin/trivy-textfile.sh`).
- A **`.timer` unit** defines **when** it runs (on boot and daily).

Unlike basic `cron`, `systemd` captures every run's stdout/stderr automatically in `journalctl` and can catch up on missed runs if the VM was powered off.

### Step 9.1 — Create the systemd service file

Create `/etc/systemd/system/trivy-scan.service`:

```bash
sudo nano /etc/systemd/system/trivy-scan.service
```

Add the following unit definition:

```ini
[Unit]
Description=Trivy scan exported as Prometheus metrics
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/trivy-textfile.sh
```

**What these lines mean:**
- `After=network-online.target`: Waits until networking is up (so Trivy can update its vulnerability database if needed).
- `Type=oneshot`: Tells systemd this command runs once and exits cleanly (rather than staying running forever as a daemon). Because of this, seeing `inactive (dead)` after a scan finishes is **completely normal**.
- `ExecStart`: The exact absolute path to the executable script you created in Step 8.1.

### Step 9.2 — Create the systemd timer file

Create `/etc/systemd/system/trivy-scan.timer`:

```bash
sudo nano /etc/systemd/system/trivy-scan.timer
```

Add the following timer definition:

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

**What these lines mean:**
- `OnBootSec=5min`: Runs a scan 5 minutes after the server boots.
- `OnCalendar=daily`: Runs once per day at midnight.
- `RandomizedDelaySec=30min`: Adds up to 30 minutes of random jitter so dozens of servers in a real fleet don't all hammer the network at the exact same second.
- `Persistent=true`: If the VM was turned off when a daily scan was due, systemd runs the missed scan shortly after the next boot.
- `WantedBy=timers.target`: Integrates the timer into Linux's standard boot-time timers list when enabled.

### Step 9.3 — Validate, enable, and test the automated scan

Verify both unit files for syntax errors, reload systemd so it sees the new files, and activate the timer:

```bash
sudo systemd-analyze verify /etc/systemd/system/trivy-scan.service /etc/systemd/system/trivy-scan.timer
sudo systemctl daemon-reload
sudo systemctl enable --now trivy-scan.timer
systemctl list-timers --all | grep trivy
```

- `systemd-analyze verify` checks unit syntax (no output means no errors).
- `systemctl daemon-reload` is required whenever you create or edit files in `/etc/systemd/system/`.
- `systemctl enable --now trivy-scan.timer` activates the **schedule** (it does not necessarily launch a scan immediately).

To trigger an immediate scan right now and inspect its logs:

```bash
sudo systemctl start trivy-scan.service
sudo systemctl status trivy-scan.service --no-pager
sudo journalctl -u trivy-scan.service -n 30 --no-pager
```

You should see `Finished trivy-scan.service` (or `Deactivated successfully`) with exit code `0` in `journalctl`.

![systemd list-timers output showing trivy-scan.timer scheduled to activate trivy-scan.service](screenshots/12-scheduled-scan.png)

*Active `trivy-scan.timer` listed by `systemctl list-timers --all`. (This lab capture reflects an earlier 6-hour test schedule; the timer file created above runs daily.)*

![journalctl output confirming successful execution of trivy-scan.service](screenshots/13-journal-logs.png)

*Inspecting `trivy-scan.service` run history in `journalctl`.*

---

## 10. WEB-01 — Install Falco and Create a Custom Detection Rule

> **Run on:** `web-01` (`172.16.0.2`)

**What is Falco?** Falco is a cloud-native runtime security tool that listens to Linux kernel **system calls** (like `execve`, which runs whenever any program starts another program). Using Linux's **modern eBPF** engine, Falco observes process activity safely without needing to compile external kernel modules.

Here, we will configure Falco to log alerts as JSON to `/var/log/falco/events.json` and write a custom rule that triggers a **`CRITICAL`** alert whenever PHP or Apache spawns a Linux shell (`sh`, `bash`, or `dash`) — a classic indicator of web-shell or remote command execution activity.

### Step 10.1 — Check kernel support and install Falco

Verify your kernel version, add Falco's official APT repository, and install Falco with the `modern_ebpf` driver:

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

**What those environment variables do:** `FALCO_FRONTEND=noninteractive` suppresses interactive installation prompts, and `FALCO_DRIVER_CHOICE=modern_ebpf` selects the modern eBPF driver (`falco-modern-bpf.service`). *(If Falco's package layout changes on a newer OS, check the [official Falco installation guide](https://falco.org/docs/getting-started/installation/).)*

### Step 10.2 — Enable JSON file output in Falco

Create the `/var/log/falco` directory and open Falco's main configuration file:

```bash
sudo mkdir -p /var/log/falco
sudo nano /etc/falco/falco.yaml
```

Update the existing `json_output` and `file_output` keys (don't add duplicates) so they match:

```yaml
json_output: true
file_output:
  enabled: true
  keep_alive: false
  filename: /var/log/falco/events.json
```

**Why JSON file output?** Writing structured JSON to `/var/log/falco/events.json` lets Grafana Alloy cleanly extract fields like `priority` and `rule` into searchable Loki labels in the next section.

### Step 10.3 — Create the custom PHP shell detection rule

Falco loads custom user rules from `/etc/falco/falco_rules.local.yaml` so your rules stay separate from the vendor defaults. Create (or open) that file:

```bash
sudo nano /etc/falco/falco_rules.local.yaml
```

Add the following rule:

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

**Understanding the Falco rule syntax:**
- `evt.type in (execve, execveat)`: Matches whenever a new program is executed.
- `proc.name in (sh, bash, dash)`: The child process being launched is a shell.
- `proc.pname in (php, php-fpm8.3, php-fpm8.4, php-cgi, apache2)`: The **parent process** (`pname`) launching that shell is PHP or Apache.
- `output`: Human-readable alert message enriched with runtime variables (`%user.name`, `%proc.pname`, `%proc.name`, `%proc.cmdline`).
- `priority: CRITICAL`: Tags the alert severity so it stands out immediately in Grafana.

Now validate the rule file, enable Falco on boot, restart it to apply your changes, and confirm it is running:

```bash
sudo falco --validate /etc/falco/falco_rules.local.yaml
sudo systemctl enable --now falco-modern-bpf.service
sudo systemctl restart falco-modern-bpf.service
sudo systemctl status falco-modern-bpf.service --no-pager
```

### Step 10.4 — Trigger a safe test detection

Run a harmless one-line PHP command that executes `id` through a shell, then inspect the tail of `/var/log/falco/events.json`:

```bash
php -r 'system("id");'
sudo tail -n 3 /var/log/falco/events.json
```

**Why this works:** PHP's `system("id")` invokes `/bin/sh -c id`. That matches every condition in `Shell Spawned by PHP Process` (`parent=php`, `process=sh`, `evt.type=execve`), so Falco immediately writes a `CRITICAL` JSON event to `/var/log/falco/events.json` without using any real exploit.

![JSON alert in /var/log/falco/events.json after running php -r system(id)](screenshots/14-falco-events.png)

*Falco writing a `CRITICAL` JSON event to `/var/log/falco/events.json` when PHP spawns `sh`.*

---

## 11. WEB-01 — Install and Configure Grafana Alloy to Ship Logs

> **Run on:** `web-01` (`172.16.0.2`)

Right now, Falco writes events to `/var/log/falco/events.json` and Trivy writes CVE findings to `/var/log/trivy/findings.log`, but both files sit only on `web-01`. **Grafana Alloy** is the lightweight collector agent that watches those files, tags each log stream with labels (`job`, `host`, `priority`, `rule`), and forwards every new line to Loki on `monitor`.

### Step 11.1 — Add Grafana's APT repository and install Alloy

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

### Step 11.2 — Add the security log pipeline to Alloy's configuration

Back up Alloy's default config, then edit it:

```bash
sudo cp /etc/alloy/config.alloy /etc/alloy/config.alloy.bak
sudo nano /etc/alloy/config.alloy
```

Scroll to the bottom of the file and add the following four-stage pipeline (substituting your `monitor` IP `172.16.0.3` if different, and keeping any existing unrelated blocks intact):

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

**How the four Alloy components chain together:**
1. **`local.file_match "security_logs"`:** Points Alloy to both log file paths and attaches static labels (`job="falco"` / `job="trivy"` and `host="web-01"`).
2. **`loki.source.file "security_logs"`:** Continuously tails both files and sends each new line to `loki.process.security_logs.receiver`.
3. **`loki.process "security_logs"`:** For lines matching `{job="falco"}`, parses the JSON and promotes `priority` and `rule` into indexed Loki labels so you can filter by them instantly in Grafana.
4. **`loki.write "monitor"`:** Sends the processed log batches over HTTP POST to Loki's push API (`http://172.16.0.3:3100/loki/api/v1/push`).

![Grafana Alloy configuration defining the four-stage security log pipeline](screenshots/15-alloy-config.png)

*The security log collection pipeline inside `/etc/alloy/config.alloy`.*

### Step 11.3 — Grant Alloy permission to read the log files (POSIX ACLs)

**Why is this step necessary?** Alloy runs as an unprivileged Linux user named `alloy`, while `/var/log/falco/events.json` and `/var/log/trivy/findings.log` are created by `root`. Instead of running Alloy as root or opening the files to all users (`chmod 777`), we use **POSIX Access Control Lists (`setfacl`)** to grant *only* the `alloy` user minimal read access.

Make sure both log files exist (from Steps 8.2 and 10.4), then apply and verify the ACLs:

```bash
sudo setfacl -m u:alloy:--x /var/log/falco
sudo setfacl -m u:alloy:r-- /var/log/falco/events.json
sudo setfacl -m u:alloy:--x /var/log/trivy
sudo setfacl -m u:alloy:r-- /var/log/trivy/findings.log

# Inspect the ACL entries:
sudo getfacl /var/log/falco/events.json
sudo getfacl /var/log/trivy/findings.log

# Prove that the alloy user can actually read both files:
sudo -u alloy head -n 1 /var/log/falco/events.json
sudo -u alloy head -n 1 /var/log/trivy/findings.log
```

**Permission breakdown:**
- `setfacl -m`: Modifies a file or directory's ACL.
- `u:alloy:--x` on a **directory**: Allows `alloy` to traverse into the folder without listing unrelated files.
- `u:alloy:r--` on a **file**: Grants read-only access to the log contents.
- `sudo -u alloy head -n 1 ...`: Runs `head` *as the actual `alloy` user* — if both commands print a JSON line without `Permission denied`, Alloy can read them.

> **Good to know:** If log rotation later recreates `events.json` or `findings.log` as a brand-new file, that new file will not automatically inherit file-level ACLs unless you configure default directory ACLs (`setfacl -d`) or logrotate post-create permissions.

![getfacl output confirming user:alloy:r-- permissions on Falco and Trivy log files and Alloy active](screenshots/16-alloy-permission.png)

*Verifying ACL read permissions (`user:alloy:r--`) on both log files and confirming the `alloy` service is active.*

### Step 11.4 — Validate and start Alloy

Validate the configuration syntax, enable and restart Alloy, and check its journal for any push or permission errors:

```bash
sudo alloy validate /etc/alloy/config.alloy
sudo systemctl enable --now alloy
sudo systemctl restart alloy
sudo systemctl status alloy --no-pager
sudo journalctl -u alloy -n 30 --no-pager
```

Confirm `alloy` is `active (running)` and that `journalctl` shows no `permission denied` or `connection refused` errors.

---

## 12. MONITOR — Connect Grafana to Prometheus and Loki

> **Run on:** `monitor` (`172.16.0.3`) and your web browser

With both `web-01` and `monitor` running, it is time to connect Grafana to Prometheus and Loki and verify that live metrics and logs are arriving.

### Step 12.1 — Confirm all monitoring containers are healthy

On `monitor`, double-check the stack before opening Grafana:

```bash
cd ~/security-monitoring/docker-compose
sudo docker compose ps
curl -s http://172.16.0.3:3100/ready
curl -s http://172.16.0.3:9090/-/ready
```

### Step 12.2 — Add Prometheus and Loki as Grafana data sources

Open Grafana in your browser at `http://172.16.0.3:3000` (or via your lab's port-forwarding URL). On a brand-new Grafana container, the default login is **`admin` / `admin`** (Grafana will prompt you to set a new password on first sign-in).

In the left sidebar, go to **Connections → Data sources → Add data source**, and add both sources using their **internal Docker Compose service names**:

| Data source | Connection URL | Verification |
|---|---|---|
| **Prometheus** | `http://prometheus:9090` | Click **Save & test** → green confirmation banner |
| **Loki** | `http://loki:3100` | Click **Save & test** → green confirmation banner |

> **Why `http://prometheus:9090` instead of `http://localhost:9090`?**
> Inside the Grafana container, `localhost` refers to **Grafana itself**, not your Ubuntu VM and not the Prometheus container. Docker Compose automatically sets up internal DNS on the Compose network so containers reach each other by their service names (`prometheus` and `loki` from `compose.yaml`).

![Grafana Prometheus data source configured at http://prometheus:9090 with successful Save and test](screenshots/17(a)-prometheus-datasource.png)

*Prometheus data source connected via internal Docker DNS (`http://prometheus:9090`).*

![Grafana Loki data source configured at http://loki:3100 with successful Save and test](screenshots/17(b)-loki-datasource.png)

*Loki data source connected via internal Docker DNS (`http://loki:3100`).*

### Step 12.3 — Run your first queries in Grafana Explore

In Grafana's left sidebar, open **Explore** to verify data is flowing before building the dashboard.

**1. Test Prometheus metrics (PromQL):**
Switch the top-left data source dropdown to **Prometheus**, switch to **Code** mode, and run one query at a time:

```promql
up{job="web-01"}
```

Expected value: **`1`** (meaning Prometheus can scrape `web-01` cleanly; `0` would mean unreachable).

```promql
trivy_vulnerabilities{severity="HIGH"}
```

Expected result: The current count of `HIGH` vulnerabilities reported by `/usr/local/bin/trivy-textfile.sh`.

![Grafana Explore showing Prometheus metric results for web-01](screenshots/18-prometheus-explore.png)

*Verifying `web-01` Prometheus metrics inside Grafana Explore.*

**2. Test Loki logs (LogQL):**
Switch the top-left data source dropdown to **Loki** and test both log streams:

```logql
{job="falco"}
```

```logql
{job="trivy"}
```

> **Tip:** If a log query comes back empty, first widen the **time range picker** in the top-right corner (for example, to **Last 1 hour** or **Last 6 hours**) or trigger a fresh Falco event (`php -r 'system("id");'`) before assuming anything is broken.

![Grafana Explore showing Falco and Trivy JSON logs returned from Loki](screenshots/19-loki-explore.png)

*Verifying Falco and Trivy logs inside Grafana Loki Explore.*

---

## 13. MONITOR — Build the Security Overview Dashboard

> **Run in:** Grafana web UI (`http://172.16.0.3:3000`)

Now combine your Prometheus metrics and Loki logs into one clean 8-panel dashboard called **WEB-01 Security Overview**.

### How to add each panel

1. In Grafana's left menu, click **Dashboards → New → New dashboard → Add visualization**.
2. Choose the **Data source** (`Prometheus` or `Loki`) listed in the table below.
3. In the right-hand panel options, pick the **Visualization** type (`Stat`, `Bar gauge`, `Time series`, or `Logs`) and set the **Panel title**.
4. Switch the query editor to **Code**, paste the query below, click **Run queries**, and click **Back to dashboard** (or **Apply**).
5. Repeat **Add → Visualization** for all 8 panels, arrange them neatly, and click **Save dashboard** as **`WEB-01 Security Overview`**.

### Panel plan

| # | Panel title | Data source | Visualization | Query type | Question answered |
|---|---|---|---|---|---|
| 1 | **Total Vulnerabilities** | Prometheus | Stat | Instant | Total OS package vulnerabilities reported |
| 2 | **High + Critical** | Prometheus | Stat | Instant | Findings requiring priority attention |
| 3 | **Fixable Vulnerabilities** | Prometheus | Stat | Instant | Findings that already have an upstream fix |
| 4 | **Last Scan Age** | Prometheus | Stat *(Unit: Duration `seconds (s)`)* | Instant | How long ago the last Trivy scan succeeded |
| 5 | **Vulnerabilities by Severity** | Prometheus | Bar gauge | Instant | Breakdown across CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN |
| 6 | **Vulnerability Count Over Time** | Prometheus | Time series | Range | How total vulnerabilities change across scans |
| 7 | **Recent Falco Security Events** | Loki | Logs | Range | Live suspicious runtime detections from Falco |
| 8 | **Trivy Findings Log** | Loki | Logs | Range | Detailed HIGH and CRITICAL CVE records from Trivy |

### Queries for each panel (with explanations)

**1. Total Vulnerabilities** *(Prometheus · Stat · Instant)*

```promql
sum(trivy_vulnerabilities{job="web-01"})
```

Sums the vulnerability counts across all five severity labels for `web-01`.

**2. High + Critical** *(Prometheus · Stat · Instant)*

```promql
sum(trivy_vulnerabilities{job="web-01",severity=~"HIGH|CRITICAL"})
```

Uses the PromQL regex matcher `=~` to include only `HIGH` and `CRITICAL` severities.

**3. Fixable Vulnerabilities** *(Prometheus · Stat · Instant)*

```promql
sum(trivy_fixable_vulnerabilities{job="web-01"})
```

Sums only the vulnerabilities where Trivy knows a fixed package version exists.

**4. Last Scan Age** *(Prometheus · Stat · Instant · Unit: `Time → duration (s)`)*

```promql
time() - max(trivy_last_scan_timestamp_seconds{job="web-01"})
```

Subtracts the last scan's Unix timestamp from the current Unix time (`time()`), giving the scan's age in seconds. Setting the panel unit to **Duration (`s`)** automatically formats it cleanly (e.g., `4.58 mins`).

**5. Vulnerabilities by Severity** *(Prometheus · Bar gauge · Instant)*

```promql
sum by (severity) (trivy_vulnerabilities{job="web-01"})
```

Keeps the `severity` label separate so Grafana renders one bar per severity level.

**6. Vulnerability Count Over Time** *(Prometheus · Time series · Range)*

```promql
sum(trivy_vulnerabilities{job="web-01"})
```

Plots total vulnerabilities across the selected time window.

**7. Recent Falco Security Events** *(Loki · Logs · Range)*

```logql
{job="falco",host="web-01"}
```

Streams live runtime alerts shipped by Alloy from `/var/log/falco/events.json`.

**8. Trivy Findings Log** *(Loki · Logs · Range)*

```logql
{job="trivy",host="web-01"}
```

Displays the JSON-formatted HIGH and CRITICAL CVE log lines from `/var/log/trivy/findings.log`.

> **Dashboard viewing tips:**
> - For live testing, set the dashboard time range to **Last 15 minutes** and auto-refresh to **5s** so fresh Falco alerts appear almost immediately.
> - Remember that Grafana's refresh button only re-queries Prometheus and Loki — it does **not** trigger Trivy. Trivy runs via `trivy-scan.timer` (or manually via `sudo systemctl start trivy-scan.service`).

![Completed 8-panel Grafana dashboard showing vulnerability stats, severity bars, trend graph, Falco events, and Trivy logs](screenshots/20-grafana-dashboard.png)

*The completed 8-panel **WEB-01 Security Overview** dashboard in Grafana.*

---

## 14. End-to-End Verification: Live Security Tests

Run these two end-to-end tests to prove that every single link in both pipelines — from Linux kernel / OS packages all the way to your browser — is working live.

### Test A — Falco runtime detection flows to Grafana

1. In Grafana, open your **Recent Falco Security Events** panel (or **Explore → Loki**) and set the time range to **Last 15 minutes** with **5s** refresh.
2. On **`web-01`**, trigger the harmless PHP shell test:

```bash
php -r 'system("id");'
sudo tail -n 3 /var/log/falco/events.json
```

3. In Grafana **Explore → Loki**, filter specifically for the custom rule:

```logql
{job="falco"} |= "Shell Spawned by PHP Process"
```

**What just happened:** `PHP spawned sh` → `Falco eBPF detected it and wrote events.json` → `Grafana Alloy tailed and parsed it` → `Loki stored it` → `Grafana displayed the CRITICAL alert`.

![End-to-end Falco detection test showing PHP command alert appearing in Grafana Loki](screenshots/21-falco-end-to-end.png)

*Live Falco detection appearing end-to-end in Grafana.*

### Test B — Trivy scan refreshes Grafana metrics

1. In Grafana, watch the **Last Scan Age** panel.
2. On **`web-01`**, trigger an immediate scan via systemd and confirm the timestamp updated:

```bash
sudo systemctl start trivy-scan.service
sudo systemctl status trivy-scan.service --no-pager
sudo journalctl -u trivy-scan.service -n 20 --no-pager
curl -s http://localhost:9100/metrics | grep trivy_last_scan_timestamp_seconds
```

3. Wait up to 15 seconds for Prometheus's next scrape and watch **Last Scan Age** drop back down to seconds.

**What just happened:** `systemd ran trivy-textfile.sh` → `Trivy scanned OS packages and atomically updated trivy.prom` → `Node Exporter published the new timestamp` → `Prometheus scraped :9100` → `Grafana updated Last Scan Age`.

> **Note:** Vulnerability counts usually stay identical across back-to-back scans if you didn't install or upgrade packages. Watching **Last Scan Age** drop is the most reliable proof that a fresh scan completed.

![End-to-end Trivy scan test showing fresh Last Scan Age metric in Grafana](screenshots/22-trivy-end-to-end.png)

*Confirming a freshly triggered `trivy-scan.service` updates Grafana's **Last Scan Age** panel.*

---

## 15. Troubleshooting Guide & Debugging Playbook

### Common issues and how to fix them

These are real issues commonly encountered when building this stack:

| Component | Symptom | Root cause | Fix & how to prove it |
|---|---|---|---|
| **MONITOR / Docker** | `permission denied` on `/var/run/docker.sock` | Your user cannot access the Docker socket without elevation | Prefix Docker commands with `sudo docker ...` and confirm `sudo docker ps` works. |
| **MONITOR / Docker APT** | `apt-get update` fails to parse `docker.sources` | Typo or malformed Deb822 entry in `/etc/apt/sources.list.d/docker.sources` | Recreate `/etc/apt/sources.list.d/docker.sources` cleanly from Step 4.1 and re-run `sudo apt-get update`. |
| **MONITOR / Loki or Prometheus** | Container fails with `"is a directory"` on config file | Bind-mount file was missing before `docker compose up`, so Docker created an empty folder instead | Remove the accidentally created directory, create the actual YAML file, confirm with `test -f ../loki/loki-config.yaml`, then run `sudo docker compose up -d`. |
| **MONITOR / Loki** | Unknown field error (e.g., typo like `nnauth_enabled`) | Misspelled YAML key in `loki-config.yaml` | Fix the spelling in `~/security-monitoring/loki/loki-config.yaml`, restart Loki (`sudo docker compose restart loki`), and check `/ready`. |
| **MONITOR / Loki** | `curl .../ready` briefly returns `503` | Normal ingester warmup grace period right after startup | Wait ~15 seconds and retry `curl -i http://172.16.0.3:3100/ready` before changing config. |
| **MONITOR / Compose** | YAML validation error (e.g., `grafana:` misaligned) | Tabs or uneven indentation under `services:` | Fix indentation with spaces only and verify with `sudo docker compose config -q`. |
| **WEB-01 / Trivy** | systemd fails with status `203/EXEC` | Blank line above `#!/usr/bin/env bash` or missing execute bit | Put `#!/usr/bin/env bash` on **line 1**, run `sudo chmod +x /usr/local/bin/trivy-textfile.sh`, and rerun `sudo systemctl start trivy-scan.service`. |
| **WEB-01 / Alloy** | Logs exist locally but never show up in Loki | `alloy` user lacks read permission on `/var/log/falco/events.json` or `/var/log/trivy/findings.log` | Re-apply `setfacl` from Step 11.3, prove access with `sudo -u alloy head -n 1 ...`, and restart `alloy`. |
| **MONITOR / Grafana** | Data source **Save & test** fails with `connection refused` | Used `http://localhost:9090` or `http://localhost:3100` inside Grafana | Use Docker Compose service names: `http://prometheus:9090` and `http://loki:3100`. |
| **Any / Trivy** | Vulnerability numbers do not change after a rescan | Installed OS packages haven't changed (or scan failed silently) | Check `sudo journalctl -u trivy-scan.service -n 30` and verify `trivy_last_scan_timestamp_seconds` increased. |

### Essential inspection commands

**On `web-01`:**

```bash
sudo systemctl status prometheus-node-exporter --no-pager
sudo journalctl -u trivy-scan.service -n 40 --no-pager
sudo journalctl -u falco-modern-bpf.service -n 40 --no-pager
sudo journalctl -u alloy -n 40 --no-pager
```

**On `monitor`:**

```bash
cd ~/security-monitoring/docker-compose
sudo docker compose ps
sudo docker compose logs --tail=50 loki
sudo docker compose logs --tail=50 prometheus
sudo docker compose logs --tail=50 grafana
```

### How to debug any break (hop-by-hop rule)

**Rule of thumb:** Always start where data is generated and check **one hop at a time**. Never edit three components simultaneously before knowing which hop failed.

**Missing vulnerability metrics:**

```text
trivy-scan.service ──▶ /var/lib/prometheus/node-exporter/trivy.prom ──▶ Node Exporter :9100/metrics ──▶ Prometheus Targets ──▶ Grafana
```

**Missing Falco alerts:**

```text
php -r 'system("id");' ──▶ /var/log/falco/events.json ──▶ sudo -u alloy head ──▶ journalctl -u alloy ──▶ Loki Explore ──▶ Grafana
```

**Grafana unreachable or data sources failing:**

```text
systemctl status docker ──▶ docker compose ps ──▶ curl /ready & /-/ready ──▶ Grafana Data Sources (http://prometheus:9090 & http://loki:3100)
```

---

## 16. Command Cheat Sheet

Key commands used throughout this guide:

| Command | What it does |
|---|---|
| `systemctl enable --now UNIT` | Enable a service/timer at boot **and** start it immediately |
| `systemctl daemon-reload` | Tell systemd to re-read newly created or edited unit files |
| `systemctl status UNIT --no-pager` | Check whether a service is active and see its latest status lines |
| `journalctl -u UNIT -n 30 --no-pager` | View the last 30 log entries for one systemd unit |
| `ss -lntp` | List listening TCP ports and the processes using them |
| `test -f FILE` | Check that a path exists and is a regular file (not a directory) |
| `docker compose config -q` | Validate `compose.yaml` syntax quietly |
| `docker compose up -d` | Start all Compose services in the background (detached) |
| `docker compose ps` | Show running status and port mappings of Compose containers |
| `setfacl -m u:USER:PERMS PATH` | Grant fine-grained POSIX ACL permissions to a specific user |
| `sudo -u alloy CMD` | Run a command *as* the `alloy` user to prove real service permissions |

---

## 17. Repository Reference & Screenshot Index

Although this guide walks you through creating every configuration file manually so you learn how each part works, verified reference copies of every file are stored in `configs/` if you want to compare your work:

```text
security-monitoring-github/
├── README.md                                  # This complete step-by-step guide
├── docs/
│   └── QUICK_REFERENCE.md                     # 1-page cheat sheet for fast health checks
├── diagrams/
│   ├── 01-architecture-diagram.png            # Architecture visual
│   └── architecture.mmd                       # Editable Mermaid source
├── configs/
│   ├── monitor/
│   │   ├── docker-compose/compose.yaml        # Docker Compose stack (Loki, Prometheus, Grafana)
│   │   ├── loki/loki-config.yaml              # Loki single-node TSDB config
│   │   └── prometheus/prometheus.yml          # Prometheus scrape config for web-01
│   └── web-01/
│       ├── trivy-textfile.sh                  # Trivy → Prometheus metrics + Loki JSON log script
│       ├── trivy-scan.service                 # systemd oneshot service unit
│       ├── trivy-scan.timer                   # systemd daily + post-boot timer unit
│       ├── falco_rules.local.yaml             # Custom Falco PHP shell-spawn detection rule
│       └── alloy-security-logs.alloy          # Grafana Alloy log-shipping pipeline
└── screenshots/
    ├── README.md                              # Screenshot index notes
    └── *.png                                  # 23 step-by-step lab captures
```

### Screenshot index

All 23 lab captures (plus the [architecture diagram](diagrams/01-architecture-diagram.png)) are embedded alongside their steps above:

| # | Capture | Section |
|---|---|---|
| 02 | [02-web-01-baseline.png](screenshots/02-web-01-baseline.png) | Step 3.1 — `web-01` baseline |
| 03 | [03-monitor-baseline.png](screenshots/03-monitor-baseline.png) | Step 3.1 — `monitor` baseline |
| 04 | [04-connectivity.png](screenshots/04-connectivity.png) | Step 3.3 — Private network ping |
| 05 | [05-docker-compose.png](screenshots/05-docker-compose.png) | Step 4.2 — Docker & Compose verification |
| 06 | [06-loki-ready.png](screenshots/06-loki-ready.png) | Step 5.5 — Loki `/ready` check |
| 07a | [07(a)-prometheus-config.png](screenshots/07(a)-prometheus-config.png) | Step 5.5 — Prometheus scrape config |
| 07b | [07(b)-prometheus-target.png](screenshots/07(b)-prometheus-target.png) | Step 5.5 — Prometheus target health |
| 08 | [08-compose.png](screenshots/08-compose.png) | Step 5.5 — Running Compose stack |
| 09 | [09-node-exporter-from-monitor.png](screenshots/09-node-exporter-from-monitor.png) | Step 6.3 — Node Exporter scraped from `monitor` |
| 10 | [10-trivy-scan.png](screenshots/10-trivy-scan.png) | Step 7.2 — Manual Trivy scan |
| 11 | [11-metric.png](screenshots/11-metric.png) | Step 8.2 — Trivy Prometheus metrics |
| 12 | [12-scheduled-scan.png](screenshots/12-scheduled-scan.png) | Step 9.3 — Active `trivy-scan.timer` |
| 13 | [13-journal-logs.png](screenshots/13-journal-logs.png) | Step 9.3 — `trivy-scan.service` journal logs |
| 14 | [14-falco-events.png](screenshots/14-falco-events.png) | Step 10.4 — Falco JSON alert output |
| 15 | [15-alloy-config.png](screenshots/15-alloy-config.png) | Step 11.2 — Alloy pipeline config |
| 16 | [16-alloy-permission.png](screenshots/16-alloy-permission.png) | Step 11.3 — Alloy ACL permissions |
| 17a | [17(a)-prometheus-datasource.png](screenshots/17(a)-prometheus-datasource.png) | Step 12.2 — Prometheus data source |
| 17b | [17(b)-loki-datasource.png](screenshots/17(b)-loki-datasource.png) | Step 12.2 — Loki data source |
| 18 | [18-prometheus-explore.png](screenshots/18-prometheus-explore.png) | Step 12.3 — Prometheus Explore |
| 19 | [19-loki-explore.png](screenshots/19-loki-explore.png) | Step 12.3 — Loki Explore |
| 20 | [20-grafana-dashboard.png](screenshots/20-grafana-dashboard.png) | Section 13 — Completed Grafana dashboard |
| 21 | [21-falco-end-to-end.png](screenshots/21-falco-end-to-end.png) | Section 14 — Falco end-to-end test |
| 22 | [22-trivy-end-to-end.png](screenshots/22-trivy-end-to-end.png) | Section 14 — Trivy end-to-end test |

Need a concise checklist after building the lab? See [docs/QUICK_REFERENCE.md](docs/QUICK_REFERENCE.md).

---

## 18. Lab Limitations & Next Steps for Production

This two-VM build is designed for learning and lab demonstration. Before deploying a similar stack in production, plan for:

- **Network security & encryption:** Put Grafana behind HTTPS/TLS with strong authentication, restrict ports `9100` and `3100` with host firewalls (`ufw`/security groups), and enable authentication/TLS between Alloy and Loki.
- **Alerting:** Add Grafana Alerting or Prometheus Alertmanager notifications (Slack, email, PagerDuty) for `CRITICAL` Falco detections, unreachable exporters (`up == 0`), and stale Trivy scans (e.g., scan age > 36 hours).
- **Log rotation & retention:** Configure `logrotate` for `/var/log/falco/events.json` and `/var/log/trivy/findings.log` with persistent group or default-ACL permissions so Alloy keeps reading cleanly after rotation, and set explicit Loki retention rules.
- **Automation at scale:** Manage additional monitored hosts with distinct `host` labels using infrastructure-as-code (Terraform) and configuration management (Ansible).

---

## Official Reference Documentation

- [Docker Engine on Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
- [Trivy Installation Guide](https://trivy.dev/docs/latest/getting-started/installation/)
- [Trivy Root Filesystem Scanning](https://trivy.dev/docs/latest/target/rootfs/)
- [Falco Installation Guide](https://falco.org/docs/getting-started/installation/)
- [Grafana Alloy on Linux](https://grafana.com/docs/alloy/latest/set-up/install/linux/)
- [Alloy `loki.source.file` Reference](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.source.file/)
- [Prometheus Node Exporter](https://github.com/prometheus/node_exporter)
- [Grafana Loki Documentation](https://grafana.com/docs/loki/latest/)
