import getpass
import hashlib
import hmac
import json
import os
import queue
import re
import socket
import threading
import time
import uuid
from datetime import datetime
from typing import Callable, Dict, Optional, Tuple
import httpx
import paramiko
from openai import OpenAI

# Клиент локального сервера Ollama работает напрямую (trust_env=False), игнорируя системный прокси VPN
client = OpenAI(
    base_url="http://127.0.0.1:11434/v1",
    api_key="ollama",
    http_client=httpx.Client(trust_env=False, timeout=45.0),
)
MODEL = "qwen2.5-coder:7b"

SSH_USER = "sre-agent"
SSH_KEY = os.path.expanduser("~/.ssh/id_ed25519")
KNOWN_HOSTS = os.path.expanduser("~/.ssh/known_hosts")
AUDIT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit.jsonl")

# Параметры защищённого аудита и отправки в SIEM
AUDIT_HMAC_KEY = os.getenv("AUDIT_HMAC_KEY", "").strip()
SIEM_ENABLED = os.getenv("SIEM_ENABLED", "false").strip().lower() in ("1", "true", "yes")
SIEM_HOST = os.getenv("SIEM_HOST", "192.168.56.13").strip()
SIEM_PORT = int(os.getenv("SIEM_PORT", "5140"))
SIEM_PROTOCOL = os.getenv("SIEM_PROTOCOL", "tcp").strip().lower()
SIEM_WEBHOOK_URL = os.getenv("SIEM_WEBHOOK_URL", "").strip()

GENESIS_HASH = "0" * 64
AUDIT_LOCK = threading.Lock()
_LAST_SEQ = 0
_LAST_HASH = GENESIS_HASH

NODES = {
    "redos-gw": "192.168.56.11",
    "redos-app": "192.168.56.12",
    "redos-db": "192.168.56.13",
}

NODE_SERVICES = {
    "redos-gw": "nginx",
    "redos-app": "app",
    "redos-db": "postgresql",
}

PORT_OWNERS = {
    "80": "redos-gw",
    "8080": "redos-app",
    "5432": "redos-db",
}

HOST_PORTS = {v: k for k, v in PORT_OWNERS.items()}

ALLOWED_REMEDIATION_RE = re.compile(
    r"^(systemctl restart (nginx|app|postgresql)|firewall-cmd --add-port=(8080|5432)/tcp --permanent\s*&&\s*firewall-cmd --reload)$"
)


# ==========================================
# ЗАЩИЩЁННЫЙ АУДИТ (HASH CHAIN) И SIEM
# ==========================================

def _compute_record_hash(payload_without_hash: dict) -> str:
    canonical = json.dumps(payload_without_hash, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if AUDIT_HMAC_KEY:
        return hmac.new(AUDIT_HMAC_KEY.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return hashlib.sha256(canonical).hexdigest()


def _init_audit_chain_state():
    global _LAST_SEQ, _LAST_HASH
    if not os.path.exists(AUDIT_FILE):
        return
    with open(AUDIT_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                if "hash" in rec and "seq" in rec:
                    _LAST_SEQ = int(rec["seq"])
                    _LAST_HASH = str(rec["hash"])
            except (json.JSONDecodeError, ValueError):
                continue


_init_audit_chain_state()


class SIEMForwarder:
    """Асинхронная отправка событий аудита в централизованный SIEM (RFC 5424 Syslog / HTTP)."""

    def __init__(self):
        self._queue: queue.Queue = queue.Queue(maxsize=2000)
        self._hostname = socket.gethostname() or "windows-sre-agent"
        self._http = httpx.Client(trust_env=False, timeout=3.0) if SIEM_WEBHOOK_URL else None
        if SIEM_ENABLED or SIEM_WEBHOOK_URL:
            t = threading.Thread(target=self._worker, daemon=True)
            t.start()

    def enqueue(self, record: dict):
        if not (SIEM_ENABLED or SIEM_WEBHOOK_URL):
            return
        try:
            self._queue.put_nowait(record)
        except queue.Full:
            print("[SIEM_WARN] Очередь отправки в SIEM переполнена, событие пропущено.")

    def _format_rfc5424(self, record: dict) -> bytes:
        # <134> = facility local0 (16 * 8) + severity informational (6)
        ts = record.get("timestamp", datetime.now().astimezone().isoformat(timespec="seconds"))
        seq = record.get("seq", 0)
        inc = record.get("incident_id", "-")
        ev = record.get("event", "-")
        sd = f'[audit@32473 seq="{seq}" incident="{inc}" event="{ev}"]'
        body = json.dumps(record, ensure_ascii=False)
        msg = f"<134>1 {ts} {self._hostname} redos-sre-agent - {ev} {sd} {body}\n"
        return msg.encode("utf-8")

    def _send_syslog(self, payload: bytes):
        if SIEM_PROTOCOL == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(payload, (SIEM_HOST, SIEM_PORT))
        else:
            with socket.create_connection((SIEM_HOST, SIEM_PORT), timeout=2.5) as sock:
                sock.sendall(payload)

    def _worker(self):
        while True:
            record = self._queue.get()
            try:
                if SIEM_ENABLED:
                    self._send_syslog(self._format_rfc5424(record))
                if SIEM_WEBHOOK_URL and self._http is not None:
                    self._http.post(SIEM_WEBHOOK_URL, json=record)
            except Exception as e:
                print(f"[SIEM_WARN] Не удалось доставить событие seq={record.get('seq')} в SIEM ({SIEM_HOST}:{SIEM_PORT}): {e}")
            finally:
                self._queue.task_done()


siem_forwarder = SIEMForwarder()


def redact_secrets(text: str) -> str:
    if not text:
        return text
    text = re.sub(
        r"(?i)\b(password|passwd|pwd|pgpassword|secret|token|api_key|apikey)\b(\s*[:=]\s*['\"]?)([^\s'\"\n]+)(['\"]?)",
        r"\1\2[REDACTED]\4",
        text,
    )
    text = re.sub(r"(?i)(Authorization:\s*(?:Bearer|Basic)\s+)[^\s\n]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)(postgres(?:ql)?://[^:\s/]+:)([^@\s]+)(@)", r"\1[REDACTED]\3", text)
    text = re.sub(
        r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        text,
    )
    return text


def log_audit(incident_id: str, event_type: str, **data):
    global _LAST_SEQ, _LAST_HASH
    with AUDIT_LOCK:
        seq = _LAST_SEQ + 1
        prev_hash = _LAST_HASH
        record = {
            "seq": seq,
            "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
            "incident_id": incident_id,
            "event": event_type,
            **data,
            "prev_hash": prev_hash,
        }
        rec_hash = _compute_record_hash(record)
        record["hash"] = rec_hash

        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

        _LAST_SEQ = seq
        _LAST_HASH = rec_hash

    siem_forwarder.enqueue(record)


def verify_audit_chain() -> dict:
    """Проверяет криптографическую целостность всей цепочки записей в audit.jsonl."""
    if not os.path.exists(AUDIT_FILE):
        return {
            "valid": True,
            "total_records": 0,
            "chained_records": 0,
            "legacy_records": 0,
            "hmac_protected": bool(AUDIT_HMAC_KEY),
            "errors": [],
        }

    total = 0
    chained = 0
    legacy = 0
    expected_prev = GENESIS_HASH
    expected_seq = 1
    errors = []

    with AUDIT_LOCK, open(AUDIT_FILE, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue
            total += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                errors.append(f"Строка {line_no}: повреждён JSON ({e})")
                continue

            if "hash" not in rec:
                legacy += 1
                continue

            chained += 1
            actual_hash = rec.get("hash")
            actual_prev = rec.get("prev_hash")
            actual_seq = rec.get("seq")

            if actual_seq != expected_seq:
                errors.append(f"Строка {line_no} (seq={actual_seq}): нарушена нумерация (ожидалось seq={expected_seq}, возможно удаление строк)")

            if actual_prev != expected_prev:
                errors.append(f"Строка {line_no} (seq={actual_seq}): разрыв цепочки prev_hash (предыдущая запись изменена или удалена)")

            copy_rec = {k: v for k, v in rec.items() if k != "hash"}
            recalculated = _compute_record_hash(copy_rec)
            if not hmac.compare_digest(str(actual_hash), recalculated):
                errors.append(f"Строка {line_no} (seq={actual_seq}, inc={rec.get('incident_id')}): несовпадение криптографического хеша (содержимое подменено)")

            expected_prev = str(actual_hash)
            expected_seq = (int(actual_seq) + 1) if isinstance(actual_seq, int) else expected_seq + 1

    return {
        "valid": len(errors) == 0,
        "total_records": total,
        "chained_records": chained,
        "legacy_records": legacy,
        "hmac_protected": bool(AUDIT_HMAC_KEY),
        "errors": errors,
    }


def show_recent_audit(limit: int = 20):
    if not os.path.exists(AUDIT_FILE):
        print("\n[AUDIT] Журнал audit.jsonl пока пуст.")
        return
    with open(AUDIT_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()[-limit:]

    print(f"\n=== ПОСЛЕДНИЕ {len(lines)} ЗАПИСЕЙ АУДИТА ({AUDIT_FILE}) ===")
    for line in lines:
        try:
            rec = json.loads(line)
            ts = rec.get("timestamp", "")
            inc = rec.get("incident_id", "")
            ev = rec.get("event", "")
            host = rec.get("host", "-")
            ip = rec.get("target_ip", "")
            loc = f"{host} ({ip})" if ip else host

            if ev == "SESSION_START":
                detail = f"источник={rec.get('source', 'CLI')} | оператор={rec.get('operator')} | задача: {rec.get('query')}"
            elif ev == "TOOL_EXEC":
                detail = f"{rec.get('tool')} | exit={rec.get('exit_code')} | {rec.get('duration_ms')}ms"
            elif ev == "GUARDRAIL_BLOCK":
                detail = f"БЛОКИРОВКА: {rec.get('command', '')} -> {rec.get('reason')}"
            elif ev == "AUTH_FAILED":
                detail = f"ОТКАЗ ДОСТУПА: ip={rec.get('client_ip')} | path={rec.get('path')} -> {rec.get('reason')}"
            elif ev == "REMEDIATION_DECISION":
                status = "РАЗРЕШЕНО" if rec.get("approved") else "ОТКЛОНЕНО"
                req_id = rec.get("approval_id", "n/a")
                detail = f"[{status}] тикет={req_id} | оператор={rec.get('operator')} | cmd='{rec.get('command')}' | причина: {rec.get('reason')}"
            elif ev == "REMEDIATION_RESULT":
                req_id = rec.get("approval_id", "n/a")
                detail = f"тикет={req_id} | exit={rec.get('exit_code')} | {rec.get('duration_ms')}ms | cmd='{rec.get('command')}'"
            elif ev == "ALERT_DEDUPLICATED":
                detail = f"пропущен дубль алерта (активен {rec.get('active_incident')}): {rec.get('query')}"
            elif ev == "SESSION_END":
                detail = f"статус={rec.get('status')} | время={rec.get('duration_sec')}s | исправлений={len(rec.get('applied_fixes', []))}"
            else:
                detail = json.dumps(rec, ensure_ascii=False)

            print(f"[{ts}] [{inc}] {ev:<20} | {loc:<24} | {detail}")
        except json.JSONDecodeError:
            continue


def extract_exit_code(res: str) -> int:
    match = re.search(r"^EXIT_CODE:\s*(-?\d+)", res, re.MULTILINE)
    return int(match.group(1)) if match else -1


# ==========================================
# ПУЛ SSH-СОЕДИНЕНИЙ НА ВРЕМЯ ИНЦИДЕНТА
# ==========================================

class SSHConnectionPool:
    """Переиспользует активные SSH-сессии в пределах одного инцидента."""

    def __init__(self):
        self._clients: Dict[str, paramiko.SSHClient] = {}
        self._lock = threading.Lock()

    def _get_or_connect(self, host: str) -> Tuple[Optional[paramiko.SSHClient], Optional[str]]:
        ip = NODES.get(host, host)
        with self._lock:
            existing = self._clients.get(host)
            if existing is not None:
                transport = existing.get_transport()
                if transport is not None and transport.is_active():
                    return existing, None
                try:
                    existing.close()
                except Exception:
                    pass
                self._clients.pop(host, None)

        ssh = paramiko.SSHClient()
        if os.path.exists(KNOWN_HOSTS):
            ssh.load_host_keys(KNOWN_HOSTS)
        ssh.set_missing_host_key_policy(paramiko.RejectPolicy())

        try:
            ssh.connect(ip, username=SSH_USER, key_filename=SSH_KEY, timeout=5, banner_timeout=5)
        except paramiko.BadHostKeyException as e:
            ssh.close()
            return None, f"SSH_HOST_KEY_ERROR: Отпечаток узла {ip} не совпадает с записью в known_hosts ({e})."
        except (paramiko.SSHException, socket.timeout, TimeoutError, OSError) as e:
            ssh.close()
            return None, (
                f"HOST_UNREACHABLE: Узел {host} ({ip}) недоступен по сети/SSH ({type(e).__name__}: {e}). "
                f"Вероятно, виртуальная машина выключена или ещё загружается."
            )

        with self._lock:
            self._clients[host] = ssh
        print(f"[SSH_POOL] Открыта сессия -> {host} ({ip})")
        return ssh, None

    def exec(self, host: str, command: str) -> str:
        ssh, err_msg = self._get_or_connect(host)
        if err_msg or ssh is None:
            return err_msg or "SSH_ERROR: Не удалось установить соединение."

        try:
            stdin, stdout, stderr = ssh.exec_command(command, timeout=15)
            stdin.close()
            stdout.channel.settimeout(15)
            stderr.channel.settimeout(15)

            out = stdout.read().decode("utf-8", errors="replace").strip()
            err = stderr.read().decode("utf-8", errors="replace").strip()
            exit_code = stdout.channel.recv_exit_status()
            raw = f"EXIT_CODE: {exit_code}\nSTDOUT:\n{out}\nSTDERR:\n{err}".strip()
            return redact_secrets(raw)
        except (socket.timeout, TimeoutError):
            self._drop(host)
            return "SSH_TIMEOUT: Команда выполнялась дольше 15 секунд."
        except Exception as e:
            self._drop(host)
            return f"SSH_ERROR ({type(e).__name__}): {e}"

    def _drop(self, host: str):
        with self._lock:
            ssh = self._clients.pop(host, None)
        if ssh is not None:
            try:
                ssh.close()
            except Exception:
                pass

    def close_all(self):
        with self._lock:
            hosts = list(self._clients.keys())
            clients = list(self._clients.values())
            self._clients.clear()
        for ssh in clients:
            try:
                ssh.close()
            except Exception:
                pass
        if hosts:
            print(f"[SSH_POOL] Закрыты сессии ({len(hosts)}): {', '.join(hosts)}")


def ssh_exec(host: str, command: str, state: Optional[dict] = None) -> str:
    pool = state.get("ssh_pool") if state else None
    if isinstance(pool, SSHConnectionPool):
        return pool.exec(host, command)

    temp_pool = SSHConnectionPool()
    try:
        return temp_pool.exec(host, command)
    finally:
        temp_pool.close_all()


def with_sudo(command: str) -> str:
    parts = [part.strip() for part in command.split("&&") if part.strip()]
    wrapped = [p if p.startswith("sudo ") else f"sudo -n {p}" for p in parts]
    return " && ".join(wrapped)


# ==========================================
# ИНСТРУМЕНТЫ ДИАГНОСТИКИ И ИСПРАВЛЕНИЯ
# ==========================================

def check_nginx_errors(host: str, state: dict) -> str:
    cmd = "sudo -n tail -n 15 /var/log/nginx/error.log"
    print(f"\n[TOOL: check_nginx_errors -> {host}]")
    t0 = time.perf_counter()
    res = ssh_exec(host, cmd, state)
    ms = int((time.perf_counter() - t0) * 1000)
    print(res)
    state["checked_nginx_errors"] = True

    log_audit(
        state["incident_id"],
        "TOOL_EXEC",
        tool="check_nginx_errors",
        host=host,
        target_ip=NODES.get(host, host),
        duration_ms=ms,
        exit_code=extract_exit_code(res),
        output_preview=res[:400],
    )
    return res


def inspect_configs(host: str, state: dict) -> str:
    cmd = "echo '=== /etc/hosts ===' && cat /etc/hosts"
    if host == "redos-gw":
        cmd += (
            " && echo '=== /etc/nginx/conf.d ===' && head -n 40 /etc/nginx/conf.d/*.conf 2>/dev/null"
            " && echo '=== NGINX SYNTAX ===' && (sudo -n nginx -t 2>&1 || true)"
        )
    elif host == "redos-app":
        cmd += " && echo '=== /opt/app.py ===' && head -n 80 /opt/app.py 2>/dev/null"

    print(f"\n[TOOL: inspect_configs -> {host}]")
    t0 = time.perf_counter()
    res = ssh_exec(host, cmd, state)
    ms = int((time.perf_counter() - t0) * 1000)
    print(res)
    state["inspected_configs"].add(host)

    if "nginx: configuration file" in res and "test failed" in res:
        state["manual_issue_detected"] = True
        res += (
            "\nКРИТИЧЕСКАЯ ОШИБКА КОНФИГУРАЦИИ: Проверка 'nginx -t' завершилась с ошибкой! "
            "Перезапуск службы не поможет — требуется ручное исправление конфигурации Nginx."
        )

    log_audit(
        state["incident_id"],
        "TOOL_EXEC",
        tool="inspect_configs",
        host=host,
        target_ip=NODES.get(host, host),
        duration_ms=ms,
        exit_code=extract_exit_code(res),
        output_preview=res[:400],
    )
    return res


def check_system_health(host: str, state: dict) -> str:
    cmd = (
        "echo '=== DISK SPACE ===' && df -hP / /var 2>/dev/null && "
        "echo '=== INODES ===' && df -iP / /var 2>/dev/null && "
        "echo '=== MEMORY ===' && free -m && "
        "echo '=== LOAD ===' && uptime && "
        "echo '=== OOM KILLER ===' && (journalctl -k -n 15 --no-pager 2>/dev/null | grep -iE 'oom|killed process' | tail -n 5 || echo 'no oom events')"
    )
    print(f"\n[TOOL: check_system_health -> {host}]")
    t0 = time.perf_counter()
    res = ssh_exec(host, cmd, state)
    ms = int((time.perf_counter() - t0) * 1000)
    print(res)
    state["checked_health"].add(host)

    alerts = []
    for pct_str, mount in re.findall(r"\s(\d+)%\s+(/\S*)", res):
        if int(pct_str) >= 90:
            alerts.append(f"раздел/inodes {mount} заполнен на {pct_str}%")

    if "killed process" in res.lower() or "out of memory" in res.lower():
        alerts.append("зафиксировано принудительное завершение процесса ядром (OOM-Killer)")

    if alerts:
        state["manual_issue_detected"] = True
        details = "; ".join(alerts)
        res += (
            f"\nКРИТИЧЕСКАЯ ПРОБЛЕМА РЕСУРСОВ ОС на '{host}': {details}. "
            "Укажи эти точные показатели в разделе 'Первопричина(ы)' итогового отчёта."
        )

    log_audit(
        state["incident_id"],
        "TOOL_EXEC",
        tool="check_system_health",
        host=host,
        target_ip=NODES.get(host, host),
        duration_ms=ms,
        exit_code=extract_exit_code(res),
        output_preview=res[:400],
    )
    return res


def check_service(host: str, service: str, state: dict) -> str:
    safe_service = re.sub(r"[^a-zA-Z0-9_.-]", "", service)
    cmd = f"echo 'STATUS:' && systemctl is-active {safe_service}; echo 'LOGS:' && journalctl -u {safe_service} -n 12 --no-pager -o cat"
    print(f"\n[TOOL: check_service({safe_service}) -> {host}]")
    t0 = time.perf_counter()
    res = ssh_exec(host, cmd, state)
    ms = int((time.perf_counter() - t0) * 1000)
    print(res)

    status_val = "unreachable" if res.startswith("HOST_UNREACHABLE:") else "unknown"
    if re.search(r"STATUS:\s*active\b", res):
        status_val = "active"
        state["active_services"].add((host, safe_service))
        state["inactive_services"].discard((host, safe_service))
    elif re.search(r"STATUS:\s*(inactive|failed|activating)\b", res):
        status_val = "inactive/failed"
        state["inactive_services"].add((host, safe_service))
        if (host, f"systemctl restart {safe_service}") in state["failed_commands"]:
            state["manual_issue_detected"] = True
            res += (
                f"\nСБОЙ ЗАПУСКА: Попытка перезапуска '{safe_service}' на '{host}' уже завершилась ошибкой! "
                f"Не вызывай apply_remediation повторно — изучи LOGS выше, проверь конфиги (inspect_configs) и выведи отчёт."
            )
        else:
            res += (
                f"\nТРЕБУЕТСЯ ДЕЙСТВИЕ: Служба '{safe_service}' на узле '{host}' не запущена! "
                f"Сразу вызови apply_remediation(host='{host}', "
                f"reason='Служба {safe_service} остановлена', command='systemctl restart {safe_service}')."
            )

    log_audit(
        state["incident_id"],
        "TOOL_EXEC",
        tool="check_service",
        host=host,
        target_ip=NODES.get(host, host),
        service=safe_service,
        detected_status=status_val,
        duration_ms=ms,
        exit_code=extract_exit_code(res),
        output_preview=res[:400],
    )
    return res


def check_network_firewall(host: str, state: dict) -> str:
    cmd = (
        "echo '=== LISTENING PORTS ===' && sudo -n ss -tlpn && "
        "echo '=== FIREWALLD ===' && sudo -n firewall-cmd --list-all && "
        "echo '=== SELINUX AVC ===' && (sudo -n ausearch --input-logs -m avc -ts recent 2>/dev/null | tail -n 5 || echo 'no recent avc')"
    )
    print(f"\n[TOOL: check_network_firewall -> {host}]")
    t0 = time.perf_counter()
    res = ssh_exec(host, cmd, state)
    ms = int((time.perf_counter() - t0) * 1000)
    print(res)
    state["checked_firewalls"].add(host)

    match = re.search(r"^\s*ports:\s*(.+)$", res, re.MULTILINE)
    if match:
        for port in re.findall(r"(\d+)/tcp", match.group(1)):
            state["open_ports"].add((host, port))

    if "avc:  denied" in res:
        state["manual_issue_detected"] = True
        res += (
            f"\nБЛОКИРОВКА SELINUX: На узле '{host}' обнаружены свежие отказы SELinux (AVC denied). "
            "Требуется ручная настройка политик SELinux."
        )

    expected_port = HOST_PORTS.get(host)
    if (
        not res.startswith("HOST_UNREACHABLE:")
        and expected_port
        and expected_port != "80"
        and (host, expected_port) not in state["open_ports"]
    ):
        res += (
            f"\nТРЕБУЕТСЯ ДЕЙСТВИЕ: Порт {expected_port}/tcp закрыт в firewalld на '{host}'! "
            f"Вызови apply_remediation(host='{host}', reason='Порт {expected_port}/tcp закрыт в firewalld', "
            f"command='firewall-cmd --add-port={expected_port}/tcp --permanent && firewall-cmd --reload')."
        )

    log_audit(
        state["incident_id"],
        "TOOL_EXEC",
        tool="check_network_firewall",
        host=host,
        target_ip=NODES.get(host, host),
        duration_ms=ms,
        exit_code=extract_exit_code(res),
        output_preview=res[:400],
    )
    return res


def check_http(host: str, url: str, state: dict) -> str:
    safe_url = re.sub(r"[^a-zA-Z0-9:/._-]", "", url)
    cmd = f"curl -sS -i -m 10 {safe_url} | head -n 15"
    print(f"\n[TOOL: check_http({safe_url}) -> {host}]")
    t0 = time.perf_counter()
    res = ssh_exec(host, cmd, state)
    ms = int((time.perf_counter() - t0) * 1000)
    print(res)

    state["needs_post_check"] = False

    log_audit(
        state["incident_id"],
        "TOOL_EXEC",
        tool="check_http",
        host=host,
        target_ip=NODES.get(host, host),
        url=safe_url,
        duration_ms=ms,
        exit_code=extract_exit_code(res),
        output_preview=res[:400],
    )

    if res.startswith("HOST_UNREACHABLE:"):
        state["unreachable_hosts"].add(host)
        res += (
            f"\nМАРШРУТИЗАЦИЯ: Входной узел '{host}' ({NODES.get(host, host)}) полностью недоступен по сети/SSH (ВМ выключена). "
            f"Не вызывай больше инструменты — сразу выведи итоговый отчёт по 4 пунктам."
        )
    elif "Name or service not known" in res or "Temporary failure in name resolution" in res:
        res += (
            "\nМАРШРУТИЗАЦИЯ: Ошибка разрешения имени хоста (DNS / /etc/hosts) на узле redos-app! "
            "Вызови inspect_configs(host='redos-app'), чтобы проверить записи в /etc/hosts."
        )
    elif "Operation timed out" in res or "504 Gateway Time-out" in res:
        res += (
            "\nМАРШРУТИЗАЦИЯ: Превышен таймаут ожидания ответа от бэкенда (узел может быть выключен или пакеты блокируются firewalld). "
            "Вызови check_service(host='redos-app', service='app') и check_network_firewall(host='redos-app')."
        )
    elif "500 Internal Server Error" in res or "503 Service Unavailable" in res:
        res += (
            "\nМАРШРУТИЗАЦИЯ: HTTP 500/503 означает сбой на участке redos-app -> redos-db (192.168.56.13:5432) или внутреннюю ошибку приложения. "
            "Вызови check_service(host='redos-app', service='app') и check_service(host='redos-db', service='postgresql')."
        )
    elif "502 Bad Gateway" in res:
        res += (
            "\nМАРШРУТИЗАЦИЯ: HTTP 502 означает сбой на участке redos-gw -> redos-app. "
            "Вызови check_nginx_errors(host='redos-gw') и check_service(host='redos-app', service='app')."
        )
    elif "Failed to connect" in res or "Connection refused" in res:
        res += (
            "\nМАРШРУТИЗАЦИЯ: Шлюз redos-gw не отвечает на порту 80. "
            "Вызови check_service(host='redos-gw', service='nginx') и check_network_firewall(host='redos-gw')."
        )
    elif "200 OK" in res and not state["remediation_applied"]:
        state["initially_healthy"] = True
        res += (
            "\nМАРШРУТИЗАЦИЯ (ЛОЖНАЯ ТРЕВОГА): Сайт уже доступен и отвечает 200 OK (цепочка redos-gw -> redos-app -> redos-db исправна). "
            "Сообщённый сбой не подтвердился. Не вызывай инструменты исправления и не пиши про правку конфигурации — "
            "сразу выведи отчёт по 4 пунктам о том, что сбой не воспроизводится и все узлы работают штатно."
        )
    elif "200 OK" in res and state["remediation_applied"]:
        fixes_summary = "; ".join(state["applied_fixes"])
        res += (
            f"\nПРОВЕРКА ПРОЙДЕНА (200 OK). Зафиксированные причины и действия: {fixes_summary}. "
            "Теперь напиши итоговый отчёт на русском языке по 4 пунктам."
        )
    return res


def is_node_healthy(host: str, state: dict) -> bool:
    svc = NODE_SERVICES.get(host)
    port = HOST_PORTS.get(host)
    return (host, svc) in state["active_services"] and (host, port) in state["open_ports"]


def cli_approval_prompt(incident_id: str, host: str, target_ip: str, reason: str, exec_cmd: str) -> Tuple[bool, str, str]:
    approval_id = uuid.uuid4().hex[:8]
    print(f"\n[!] Агент предлагает исправление на {host} ({target_ip}) [ID тикета: {approval_id}]:")
    print(f"    Причина: {reason}")
    print(f"    Команда: {exec_cmd}")
    confirm = input("    Выполнить команду? [y/N]: ").strip().lower()
    return confirm in ("y", "yes", "д", "да"), getpass.getuser(), approval_id


def apply_remediation(host: str, reason: str, command: str, state: dict) -> str:
    clean_cmd = re.sub(r"\bsudo\s+(-n\s+)?", "", command.strip())
    target_ip = NODES.get(host, host)

    if host in state["unreachable_hosts"]:
        err = (
            f"GUARDRAIL_REJECTED: Узел '{host}' ({target_ip}) недоступен по сети/SSH (ВМ выключена). "
            f"Выполнение команд невозможно — сразу выведи итоговый отчёт по 4 пунктам."
        )
        print(f"\n[GUARDRAIL] {err}")
        log_audit(state["incident_id"], "GUARDRAIL_BLOCK", host=host, target_ip=target_ip, command=clean_cmd, reason=err)
        return err

    if (host, clean_cmd) in state["failed_commands"]:
        err = (
            f"GUARDRAIL_REJECTED: Команда '{clean_cmd}' на '{host}' уже выполнялась и завершилась с ошибкой. "
            f"Повторный запуск запрещён — проверь логи (check_service) и конфиги (inspect_configs) и выведи отчёт."
        )
        print(f"\n[GUARDRAIL] {err}")
        log_audit(state["incident_id"], "GUARDRAIL_BLOCK", host=host, target_ip=target_ip, command=clean_cmd, reason=err)
        return err

    if not ALLOWED_REMEDIATION_RE.match(clean_cmd):
        err = (
            "GUARDRAIL_REJECTED: Команда не входит в белый список sudoers! "
            "Разрешены только 'systemctl restart <service>' или 'firewall-cmd --add-port=<port>/tcp --permanent && firewall-cmd --reload'."
        )
        print(f"\n[GUARDRAIL] {err}")
        log_audit(state["incident_id"], "GUARDRAIL_BLOCK", host=host, target_ip=target_ip, command=clean_cmd, reason=err)
        return err

    if state.get("initially_healthy"):
        err = (
            "GUARDRAIL_REJECTED: Первичная проверка показала 200 OK (OK: app -> db). "
            "Кластер полностью исправен, любые изменения заблокированы."
        )
        print(f"\n[GUARDRAIL] {err}")
        log_audit(state["incident_id"], "GUARDRAIL_BLOCK", host=host, target_ip=target_ip, command=clean_cmd, reason=err)
        return err

    if is_node_healthy(host, state):
        err = (
            "GUARDRAIL_REJECTED: Службы active и порты в firewalld открыты! Проблема вызвана ошибкой в конфигурации или ресурсах ОС "
            "(например, в /etc/hosts, конфиге Nginx или переполнении диска). "
            "Не вызывай apply_remediation — проверь конфиги (inspect_configs) и ресурсы (check_system_health) и выведи отчёт."
        )
        print(f"\n[GUARDRAIL] {err}")
        log_audit(state["incident_id"], "GUARDRAIL_BLOCK", host=host, target_ip=target_ip, command=clean_cmd, reason=err)
        return err

    restart_match = re.match(r"^systemctl restart (\S+)$", clean_cmd)
    if restart_match and (host, restart_match.group(1)) in state["active_services"]:
        err = (
            f"GUARDRAIL_REJECTED: Служба '{restart_match.group(1)}' на '{host}' УЖЕ active! "
            f"Не перезапускай её — проверь firewalld, конфиги (inspect_configs) или ресурсы ОС (check_system_health)."
        )
        print(f"\n[GUARDRAIL] {err}")
        log_audit(state["incident_id"], "GUARDRAIL_BLOCK", host=host, target_ip=target_ip, command=clean_cmd, reason=err)
        return err

    if clean_cmd.startswith("firewall-cmd") and host not in state["checked_firewalls"]:
        err = f"GUARDRAIL_REJECTED: Сначала вызови check_network_firewall(host='{host}'), чтобы проверить порты!"
        print(f"\n[GUARDRAIL] {err}")
        log_audit(state["incident_id"], "GUARDRAIL_BLOCK", host=host, target_ip=target_ip, command=clean_cmd, reason=err)
        return err

    for port, expected_host in PORT_OWNERS.items():
        if re.search(rf"--add-port={port}/", clean_cmd):
            if host != expected_host:
                err = (
                    f"GUARDRAIL_REJECTED: Порт {port} принадлежит '{expected_host}', а не '{host}'. "
                    f"Вызови apply_remediation с host='{expected_host}'."
                )
                print(f"\n[GUARDRAIL] {err}")
                log_audit(state["incident_id"], "GUARDRAIL_BLOCK", host=host, target_ip=target_ip, command=clean_cmd, reason=err)
                return err
            if (host, port) in state["open_ports"]:
                err = (
                    f"GUARDRAIL_REJECTED: Порт {port}/tcp УЖЕ открыт на '{host}'! "
                    f"Проверь статус службы через check_service(host='{host}', service='{NODE_SERVICES[host]}')."
                )
                print(f"\n[GUARDRAIL] {err}")
                log_audit(state["incident_id"], "GUARDRAIL_BLOCK", host=host, target_ip=target_ip, command=clean_cmd, reason=err)
                return err

    exec_cmd = with_sudo(clean_cmd)
    approval_fn = state.get("approval_handler") or cli_approval_prompt
    res_approval = approval_fn(state["incident_id"], host, target_ip, reason, exec_cmd)
    if len(res_approval) == 3:
        approved, approver, approval_id = res_approval
    else:
        approved, approver = res_approval
        approval_id = "n/a"

    log_audit(
        state["incident_id"],
        "REMEDIATION_DECISION",
        approval_id=approval_id,
        host=host,
        target_ip=target_ip,
        reason=reason,
        command=exec_cmd,
        approved=approved,
        operator=approver,
    )

    if not approved:
        state["operator_rejected"] = True
        return f"Оператор ({approver}) отклонил выполнение команды или истекло время ожидания. Не предлагай эту команду снова — выведи итоговый отчёт по 4 пунктам."

    t0 = time.perf_counter()
    res = ssh_exec(host, exec_cmd, state)
    ms = int((time.perf_counter() - t0) * 1000)
    exit_code = extract_exit_code(res)
    print(f"[RESULT]\n{res}")

    log_audit(
        state["incident_id"],
        "REMEDIATION_RESULT",
        approval_id=approval_id,
        host=host,
        target_ip=target_ip,
        command=exec_cmd,
        duration_ms=ms,
        exit_code=exit_code,
        output=res,
    )

    if exit_code == 0:
        state["remediation_applied"] = True
        state["needs_post_check"] = True
        state["applied_fixes"].append(f"[{host}] {reason} -> выполнена команда: {clean_cmd}")
        if restart_match:
            svc = restart_match.group(1)
            state["inactive_services"].discard((host, svc))
            state["active_services"].add((host, svc))
    else:
        state["failed_commands"].add((host, clean_cmd))
        state["manual_issue_detected"] = True
        res += (
            f"\nREMEDIATION_FAILED: Команда '{clean_cmd}' завершилась с ошибкой (EXIT_CODE: {exit_code}). "
            f"Повторный запуск запрещён. Проверь логи службы через check_service и конфиги через inspect_configs, затем выведи отчёт."
        )
    return res


def execute_tool(fn_name: str, args: dict, state: dict) -> str:
    if fn_name == "check_nginx_errors":
        args = {"host": args.get("host", "redos-gw")}

    target_host = args.get("host", "")

    if target_host in state["unreachable_hosts"]:
        msg = (
            f"HOST_UNREACHABLE: Узел '{target_host}' ({NODES.get(target_host, target_host)}) уже проверен и полностью недоступен по сети/SSH "
            f"(вероятно, ВМ выключена). Не вызывай больше инструменты для '{target_host}' — сразу выведи итоговый отчёт по 4 пунктам."
        )
        print(f"\n[SKIP] {msg}")
        return msg

    call_key = (fn_name, json.dumps(args, sort_keys=True))
    if fn_name not in ("apply_remediation", "check_http") and call_key in state["seen_calls"]:
        svc = NODE_SERVICES.get(target_host, "")
        port = HOST_PORTS.get(target_host, "")

        if state["unreachable_hosts"]:
            dead = ", ".join(sorted(state["unreachable_hosts"]))
            hint = f" Узел {dead} недоступен по SSH (ВМ выключена). Не вызывай инструменты — сразу выведи итоговый отчёт по 4 пунктам."
        elif (target_host, svc) in state["inactive_services"] and (target_host, f"systemctl restart {svc}") not in state["failed_commands"]:
            hint = f" Служба {svc} на {target_host} остановлена! Вызови apply_remediation для 'systemctl restart {svc}'."
        elif target_host in state["checked_firewalls"] and (target_host, port) not in state["open_ports"] and port != "80":
            hint = f" Порт {port}/tcp на {target_host} закрыт! Вызови apply_remediation для открытия порта {port}/tcp на {target_host}."
        elif target_host and target_host not in state["inspected_configs"]:
            hint = f" Вызови inspect_configs(host='{target_host}'), чтобы проверить конфигурации."
        elif target_host and target_host not in state["checked_health"]:
            hint = f" Вызови check_system_health(host='{target_host}'), чтобы проверить диск, память и OOM-killer."
        else:
            hint = " Все проверки выполнены — выведи итоговый отчёт по 4 пунктам (не придумывай выполненные команды, если apply_remediation не вызывался)."

        msg = f"ALREADY_CHECKED: {fn_name}({args}) уже выполнен. Не повторяй его!{hint}"
        print(f"\n[SKIP] {msg}")
        return msg
    state["seen_calls"].add(call_key)

    if fn_name == "check_nginx_errors":
        out = check_nginx_errors(args["host"], state)
    elif fn_name == "inspect_configs":
        out = inspect_configs(args["host"], state)
    elif fn_name == "check_system_health":
        out = check_system_health(args["host"], state)
    elif fn_name == "check_service":
        out = check_service(args["host"], args["service"], state)
    elif fn_name == "check_network_firewall":
        out = check_network_firewall(args["host"], state)
    elif fn_name == "check_http":
        out = check_http(args["host"], args["url"], state)
    elif fn_name == "apply_remediation":
        out = apply_remediation(args["host"], args["reason"], args["command"], state)
    else:
        return f"Неизвестный инструмент: {fn_name}"

    if out.startswith("HOST_UNREACHABLE:") and target_host:
        state["unreachable_hosts"].add(target_host)
        out += (
            f"\nМАРШРУТИЗАЦИЯ: Узел '{target_host}' недоступен по SSH (ВМ выключена или нет сети). "
            f"Удалённое исправление невозможно. Не вызывай больше инструменты для '{target_host}' — "
            f"сразу выведи итоговый отчёт по 4 пунктам и укажи необходимость запустить ВМ в гипервизоре."
        )
    return out


def parse_fallback_tools(text: str) -> list:
    if not text:
        return []
    sanitized = re.sub(r"\\'", "'", text)
    decoder = json.JSONDecoder()
    calls = []
    idx = 0
    while idx < len(sanitized):
        start = sanitized.find("{", idx)
        if start == -1:
            break
        try:
            obj, end = decoder.raw_decode(sanitized, start)
            if isinstance(obj, dict) and "name" in obj and "arguments" in obj:
                args = obj["arguments"]
                if isinstance(args, str):
                    args = json.loads(args)
                if isinstance(args, dict):
                    calls.append((obj["name"], args))
            idx = end
        except json.JSONDecodeError:
            idx = start + 1
    return calls


TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "check_nginx_errors",
            "description": "Прочитать последние 15 строк /var/log/nginx/error.log на шлюзе redos-gw.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "enum": ["redos-gw"]},
                },
                "required": ["host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_configs",
            "description": "Прочитать /etc/hosts, конфиги Nginx + 'nginx -t' (на redos-gw) или код /opt/app.py (на redos-app).",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "enum": list(NODES.keys())},
                },
                "required": ["host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_system_health",
            "description": "Проверить место на диске (df -h), inodes (df -i), память (free -m), нагрузку CPU и OOM-Killer на узле.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "enum": list(NODES.keys())},
                },
                "required": ["host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_service",
            "description": "Проверить статус systemd-службы (nginx, app, postgresql) и её последние 12 строк лога.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "enum": list(NODES.keys())},
                    "service": {"type": "string"},
                },
                "required": ["host", "service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_network_firewall",
            "description": "Проверить открытые TCP-сокеты, правила firewalld (--list-all) и блокировки SELinux на узле.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "enum": list(NODES.keys())},
                },
                "required": ["host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_http",
            "description": "Выполнить HTTP-запрос curl с указанного узла для проверки доступности сервиса.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "enum": list(NODES.keys())},
                    "url": {"type": "string"},
                },
                "required": ["host", "url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "apply_remediation",
            "description": "Выполнить разрешённую команду исправления на целевом узле после подтверждения человеком.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "enum": list(NODES.keys())},
                    "reason": {"type": "string"},
                    "command": {"type": "string"},
                },
                "required": ["host", "reason", "command"],
            },
        },
    },
]

SYSTEM_PROMPT = """Ты SRE/NetOps ИИ-агент, обслуживающий кластер из 3 серверов РЕД ОС 8 под учётной записью sre-agent:
- redos-gw (192.168.56.11): Nginx reverse proxy (порт 80 -> redos-app:8080), служба: nginx
- redos-app (192.168.56.12): Python-бэкенд (/opt/app.py, порт 8080 -> redos-db:5432), служба: app
- redos-db (192.168.56.13): PostgreSQL (порт 5432), служба: postgresql

Строгие правила:
1. ЗАПРЕЩЕНО придумывать вывод команд или писать, что служба была перезапущена, если ты не вызывал apply_remediation!
2. Выполняй не более 1-2 вызовов за один шаг и всегда читай их вывод согласно разделу МАРШРУТИЗАЦИЯ.
3. Если первичная проверка вернула 200 OK (ЛОЖНАЯ ТРЕВОГА) — не вызывай инструменты исправления и сразу сообщи в отчёте, что сбой не подтвердился.
4. Если инструмент вернул HOST_UNREACHABLE (узел недоступен по SSH / ВМ выключена) — не вызывай инструменты исправления и сразу выведи итоговый отчёт по 4 пунктам, указав на необходимость включить ВМ в гипервизоре.
5. Если службы STATUS: active и порты открыты, проверь конфигурации (inspect_configs) и системные ресурсы (check_system_health: диск, inodes, память, OOM-killer).
6. После каждого успешного выполнения apply_remediation ОБЯЗАТЕЛЬНО вызови check_http(host="redos-gw", url="http://192.168.56.11"), чтобы убедиться в восстановлении сайта.
7. Выводи итоговый отчёт на русском языке строго из 4 нумерованных пунктов:
1. Симптом сбоя: <заявленная проблема и реальный ответ check_http>
2. Первопричина(ы): <точная причина, подтверждённая инструментами, или констатация исправности>
3. Выполненные действия: <только реально выполненные команды или "Изменения не вносились (требуется включение ВМ / ручная правка)">
4. Текущий статус: <фактическое состояние стенда после проверки>"""


def ask_agent(
    user_query: str,
    approval_handler: Optional[Callable[[str, str, str, str, str], Tuple[bool, ...]]] = None,
    notify_handler: Optional[Callable[[str, str, str], None]] = None,
    source: str = "CLI",
    incident_id: Optional[str] = None,
) -> dict:
    session_start = time.perf_counter()
    incident_id = incident_id or f"INC-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
    operator = getpass.getuser() if source == "CLI" else f"webhook:{source}"
    ssh_pool = SSHConnectionPool()

    state = {
        "incident_id": incident_id,
        "operator": operator,
        "approval_handler": approval_handler,
        "ssh_pool": ssh_pool,
        "seen_calls": set(),
        "open_ports": set(),
        "checked_firewalls": set(),
        "checked_health": set(),
        "active_services": set(),
        "inactive_services": set(),
        "unreachable_hosts": set(),
        "inspected_configs": set(),
        "failed_commands": set(),
        "checked_nginx_errors": False,
        "remediation_applied": False,
        "needs_post_check": False,
        "initially_healthy": False,
        "manual_issue_detected": False,
        "operator_rejected": False,
        "applied_fixes": [],
    }

    try:
        log_audit(
            incident_id,
            "SESSION_START",
            source=source,
            operator=operator,
            ssh_user=SSH_USER,
            model=MODEL,
            query=user_query,
        )
        print(f"[AUDIT] Инцидент зарегистрирован ({source}): {incident_id}")

        initial_http = check_http("redos-gw", "http://192.168.56.11", state)
        has_initial_error = any(
            err in initial_http
            for err in (
                "502 Bad Gateway",
                "504 Gateway Time-out",
                "500 Internal Server Error",
                "503 Service Unavailable",
                "Failed to connect",
                "Connection refused",
                "Operation timed out",
                "HOST_UNREACHABLE",
            )
        )

        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": f"Источник: {source}\nЗадача / алерт: {user_query}\n\nРезультат первичной проверки доступности:\n{initial_http}",
            },
        ]
        blocked_streak = 0
        nudges = 0

        for _ in range(10):
            try:
                response = client.chat.completions.create(
                    model=MODEL,
                    messages=messages,
                    tools=TOOLS,
                    temperature=0.1,
                    max_tokens=512,
                )
            except Exception as e:
                report = (
                    f"1. Симптом сбоя: Получен запрос '{user_query}', первичная проверка: {initial_http.splitlines()[0]}.\n"
                    f"2. Первопричина(ы): Локальный сервер ИИ (Ollama 127.0.0.1:11434) недоступен ({type(e).__name__}: {e}).\n"
                    f"3. Выполненные действия: Изменения не вносились (автоматический анализ невозможен без Ollama).\n"
                    f"4. Текущий статус: Запустите службу Ollama на управляющем хосте и повторите проверку."
                )
                print(f"\n[LLM_ERROR] {report}")
                log_audit(
                    incident_id,
                    "SESSION_END",
                    status="LLM_UNAVAILABLE",
                    duration_sec=round(time.perf_counter() - session_start, 2),
                    applied_fixes=state["applied_fixes"],
                    summary=report[:500],
                )
                if notify_handler:
                    notify_handler(incident_id, "LLM_UNAVAILABLE", report)
                return {"incident_id": incident_id, "status": "LLM_UNAVAILABLE", "report": report}

            msg = response.choices[0].message
            messages.append(msg.model_dump(exclude_none=True))

            calls_to_run = []
            is_native = False

            if msg.tool_calls:
                is_native = True
                for tc in msg.tool_calls[:2]:
                    raw_args = tc.function.arguments
                    args = raw_args if isinstance(raw_args, dict) else json.loads(raw_args)
                    calls_to_run.append((tc.id, tc.function.name, args))
            else:
                for fn_name, args in parse_fallback_tools(msg.content)[:2]:
                    calls_to_run.append((None, fn_name, args))

            if calls_to_run:
                results_text = []
                blocked_in_turn = 0
                for tc_id, fn_name, args in calls_to_run:
                    output = execute_tool(fn_name, args, state)
                    if output.startswith(("ALREADY_CHECKED:", "GUARDRAIL_REJECTED:", "HOST_UNREACHABLE:")):
                        blocked_in_turn += 1
                    if is_native:
                        messages.append({
                            "role": "tool",
                            "tool_call_id": tc_id,
                            "content": output,
                        })
                    else:
                        results_text.append(f"[{fn_name} -> {args.get('host', '')}]:\n{output}")

                if not is_native:
                    messages.append({
                        "role": "user",
                        "content": "Результаты инструментов:\n\n" + "\n\n".join(results_text),
                    })

                blocked_streak = blocked_streak + 1 if blocked_in_turn == len(calls_to_run) else 0
                if blocked_streak >= 3:
                    if state["unreachable_hosts"]:
                        dead_hosts = ", ".join(sorted(state["unreachable_hosts"]))
                        report = (
                            f"1. Симптом сбоя: Сайт http://192.168.56.11 недоступен при проверке.\n"
                            f"2. Первопричина(ы): Узел {dead_hosts} недоступен по сети и SSH (вероятно, ВМ выключена или зависла).\n"
                            f"3. Выполненные действия: Изменения не вносились (удалённое восстановление невозможно без запуска ВМ).\n"
                            f"4. Текущий статус: Узел {dead_hosts} отключён, требуется запуск виртуальной машины в гипервизоре."
                        )
                        status_code = "HOST_UNREACHABLE"
                    else:
                        report = "Агент остановлен: повторные заблокированные вызовы без прогресса."
                        status_code = "ABORTED_GUARDRAIL"

                    print(f"\n[!] {report}")
                    log_audit(
                        incident_id,
                        "SESSION_END",
                        status=status_code,
                        duration_sec=round(time.perf_counter() - session_start, 2),
                        applied_fixes=state["applied_fixes"],
                        summary=report[:500],
                    )
                    if notify_handler:
                        notify_handler(incident_id, status_code, report)
                    return {"incident_id": incident_id, "status": status_code, "report": report}
                continue

            if has_initial_error and not state["seen_calls"] and not state["unreachable_hosts"] and nudges < 3:
                nudges += 1
                messages.pop()
                print("\n[GUARDRAIL] Пресечена попытка выдать отчёт без вызова инструментов. Перенаправляю на диагностику...")
                log_audit(incident_id, "GUARDRAIL_BLOCK", host="local", reason="Попытка выдать отчёт без вызова инструментов")
                messages.append({
                    "role": "user",
                    "content": (
                        "ОШИБКА: Ты не вызвал ни одного инструмента диагностики! Выдумывать вывод команд запрещено. "
                        "Немедленно вызови инструменты проверки согласно разделу МАРШРУТИЗАЦИЯ."
                    ),
                })
                continue

            if state["inactive_services"] and not state["operator_rejected"] and not state["manual_issue_detected"] and nudges < 3:
                host, svc = next(iter(state["inactive_services"]))
                if (host, f"systemctl restart {svc}") not in state["failed_commands"] and host not in state["unreachable_hosts"]:
                    nudges += 1
                    messages.append({
                        "role": "user",
                        "content": (
                            f"Ты не вызвал инструмент исправления! Служба '{svc}' на узле '{host}' всё ещё остановлена. "
                            f"Вызови apply_remediation(host='{host}', reason='Служба {svc} остановлена', command='systemctl restart {svc}')."
                        ),
                    })
                    continue

            if state["needs_post_check"] and nudges < 3:
                nudges += 1
                messages.pop()
                print("\n[GUARDRAIL] Требуется контрольная проверка сайта после исправления...")
                messages.append({
                    "role": "user",
                    "content": (
                        "Ты применил исправление, но не проверил доступность сайта! "
                        "Обязательно вызови check_http(host='redos-gw', url='http://192.168.56.11') перед финальным отчётом."
                    ),
                })
                continue

            final_report = msg.content or ""
            if state["unreachable_hosts"] and "1." not in final_report:
                dead_hosts = ", ".join(sorted(state["unreachable_hosts"]))
                final_report = (
                    f"1. Симптом сбоя: При проверке http://192.168.56.11 получен сбой (502 Bad Gateway / нет маршрута до узла).\n"
                    f"2. Первопричина(ы): Узел {dead_hosts} недоступен по сети и SSH (виртуальная машина выключена или загружается).\n"
                    f"3. Выполненные действия: Изменения не вносились (удалённое восстановление невозможно без запуска ВМ).\n"
                    f"4. Текущий статус: Узел {dead_hosts} отключён, требуется запуск виртуальной машины в гипервизоре."
                )

            print(f"\n[AGENT]:\n{final_report}")
            if state["remediation_applied"]:
                session_status = "RESOLVED"
            elif state["unreachable_hosts"]:
                session_status = "HOST_UNREACHABLE"
            elif state["operator_rejected"]:
                session_status = "REMEDIATION_REJECTED"
            elif state["manual_issue_detected"]:
                session_status = "MANUAL_ACTION_REQUIRED"
            elif state["initially_healthy"]:
                session_status = "FALSE_ALARM"
            else:
                session_status = "DIAGNOSED_ONLY"

            log_audit(
                incident_id,
                "SESSION_END",
                status=session_status,
                duration_sec=round(time.perf_counter() - session_start, 2),
                applied_fixes=state["applied_fixes"],
                summary=final_report[:500],
            )
            if notify_handler:
                notify_handler(incident_id, session_status, final_report)
            return {"incident_id": incident_id, "status": session_status, "report": final_report}

        report = "Достигнут лимит шагов диагностики."
        print(f"\n[!] {report}")
        log_audit(
            incident_id,
            "SESSION_END",
            status="MAX_STEPS_REACHED",
            duration_sec=round(time.perf_counter() - session_start, 2),
            applied_fixes=state["applied_fixes"],
        )
        if notify_handler:
            notify_handler(incident_id, "MAX_STEPS_REACHED", report)
        return {"incident_id": incident_id, "status": "MAX_STEPS_REACHED", "report": report}
    finally:
        ssh_pool.close_all()


if __name__ == "__main__":
    while True:
        q = input("\nЗадача для агента (или audit / verify / exit): ").strip()
        if q.lower() in ("exit", "quit"):
            break
        if q.lower() == "audit":
            show_recent_audit(20)
            continue
        if q.lower() == "verify":
            print(json.dumps(verify_audit_chain(), ensure_ascii=False, indent=2))
            continue
        if q:
            ask_agent(q)
