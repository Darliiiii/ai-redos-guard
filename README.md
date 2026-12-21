![CI](https://github.com/Darliiiii/ai-redos-guard/actions/workflows/ci.yml/badge.svg)
ai-redos-guard

Autonomous SRE/NetOps agent for diagnosing and performing human-in-the-loop remediation across a 3-node RED OS 8 cluster (Nginx, Python backend, PostgreSQL).

Built with FastAPI, Ollama (qwen2.5-coder:7b), Paramiko, SQLite (WAL), Telegram Bot API, Prometheus + Alertmanager, and an append-only rsyslog SIEM.

Architecture
```text
                +-----------------------------------+
                | Prometheus + Blackbox + Alertmgr  |
                |        (redos-db:9090/9093)       |
                +-----------------+-----------------+
                                  | Bearer / HMAC webhook
                                  v
+-------------+     +-------------+     +-------------------+
|  redos-gw   | --> |  redos-app  | --> |     redos-db      |
| Nginx :80   |     | Python :8080|     | PostgreSQL :5432  |
+-------------+     +-------------+     | rsyslog SIEM :5140|
                           ^            |   (chattr +a)     |
                           | SSH pool   +---------^---------+
                     +-----+-----+                | RFC 5424 Syslog
                     | agent.py  |----------------+
                     | (Ollama)  |  audit.jsonl (HMAC chain)
                     +-----^-----+
                           |
                     +-----+-----+
                     | server.py | <---> Telegram ChatOps
                     | (FastAPI) | <---> SQLite WAL (sre_state.db)
                     +-----------+
```
Key Engineering Features

Autonomous Diagnostics & Guardrails

Diagnoses 502/504/500 errors, unreachable VMs (HOST_UNREACHABLE), Nginx syntax (nginx -t), /etc/hosts, disk/inode exhaustion, RAM pressure, OOM-Killer events, firewalld, and SELinux AVC denials.

Strict command allowlist (systemctl restart <nginx|app|postgresql> and firewall-cmd for backend/DB ports only).

Secret redaction in command outputs before logging or sending to the LLM.

Per-Incident SSH Connection Pool

SSHConnectionPool reuses active Paramiko sessions across all diagnostic and remediation steps within an incident_id and closes them cleanly on completion.

Enforces RejectPolicy() against ~/.ssh/known_hosts.

Persistent Approval Queue (SQLite)

Stores Telegram approval tickets in sre_state.db (WAL mode).

Recovers PENDING tickets left over from a crash or restart, marks them INTERRUPTED, and updates the corresponding Telegram cards.

Zero-Trust API & Tamper-Evident Audit

Protects /webhook/alert, /approval/{id}, /tickets, /audit, and /audit/verify with Authorization: Bearer (constant-time hmac.compare_digest) and optional X-Signature-256 (HMAC-SHA256) verification.

Chains every entry in audit.jsonl with seq, prev_hash, and HMAC-SHA256 hash, verifiable on demand via /verify or GET /audit/verify.

Asynchronously forwards audit events via RFC 5424 Syslog (TCP :5140) to redos-db into an append-only file (chattr +a).

Prometheus + Alertmanager Integration

node_exporter with --collector.systemd ([.]service unit filter) on all 3 nodes.

blackbox_exporter HTTP 200 probe for http://192.168.56.11.

Alert rules for InstanceDown, WebsiteHttp5xxOrDown, CriticalSystemdServiceDown, DiskSpaceLow, and HighMemoryUsage.

Native handling of firing and resolved Alertmanager webhooks.

Project Structure

ai-redos-guard/
├── agent.py                  # LLM agent, SSH pool, diagnostic tools, HMAC audit chain, SIEM forwarder
├── server.py                 # FastAPI webhook server, auth middleware, SQLite ticket store, Telegram bot
├── requirements.txt          # Python dependencies
├── .env.example              # Environment variable template (no real secrets)
├── .gitignore                # Excludes .env, *.db, audit.jsonl, venv/, etc.
└── configs/
    ├── node_exporter.service # systemd unit with --collector.systemd
    ├── blackbox.yml          # HTTP 200 probe module
    ├── alerts.yml            # Prometheus alerting rules
    ├── prometheus.yml        # Scrape targets and Alertmanager integration
    ├── alertmanager.yml      # Authenticated webhook receiver (placeholder token)
    └── 10-sre-siem.conf      # rsyslog TCP :5140 collector config

Quick Start

1. Prerequisites

Python 3.10+

Running local Ollama instance with qwen2.5-coder:7b

SSH key-based access for sre-agent user with passwordless sudo for allowed commands

Pre-populated ~/.ssh/known_hosts for the cluster nodes

2. Install & Configure

git clone https://github.com/Darliiiii/ai-redos-guard.git
cd ai-redos-guard

python -m venv venv
# Windows:
venv\Scripts\activate
# Linux:
# source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env

Edit .env and set your real tokens and secrets:

TG_BOT_TOKEN, TG_ALLOWED_CHAT_IDS

API_AUTH_TOKEN, WEBHOOK_HMAC_SECRET, AUDIT_HMAC_KEY

SIEM_ENABLED, SIEM_HOST, SIEM_PORT, SIEM_PROTOCOL

WATCHDOG_ENABLED=false (set to true to enable the built-in fallback HTTP watchdog)

3. Run the Agent Server

python server.py

(Note: run with a single worker process because deduplication lock and cooldown flags are kept in memory.)

Telegram Commands

Command

Description

/nodes

Fast TCP check for SSH (:22) and service ports on all 3 nodes

/check

Run a full AI diagnostic session on the cluster

/tickets

Show recent approval tickets from SQLite (sre_state.db)

/audit

Show recent entries from audit.jsonl

/verify

Verify the cryptographic HMAC-SHA256 hash chain of audit.jsonl

/status

Show current agent status and monitoring mode

API Endpoints

All endpoints except /health require Authorization: Bearer <API_AUTH_TOKEN>.

GET /health — Server status, auth/SIEM flags, and audit chain validity

POST /webhook/alert — Accepts Alertmanager webhooks (firing / resolved) or generic JSON alerts

POST /approval/{approval_id} — Programmatic approve/reject endpoint

GET /tickets — List recent approval tickets from SQLite

GET /audit — List recent records from audit.jsonl

GET /audit/verify — Return full hash-chain integrity report

Security Notes

Never commit .env, sre_state.db, audit.jsonl, or SSH keys (excluded via .gitignore).

Replace REPLACE_WITH_API_AUTH_TOKEN in configs/alertmanager.yml with your actual API_AUTH_TOKEN on the monitoring server.

On redos-db, protect /var/log/siem/sre-agent-audit.log with chattr +a to enforce append-only storage.
