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