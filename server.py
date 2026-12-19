from contextlib import asynccontextmanager
import hashlib
import hmac
import html
import json
import os
import socket
import sqlite3
import threading
import time
import uuid
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import httpx
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel

# Автоматическая загрузка переменных из файла .env в папке проекта
_env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.exists(_env_path):
    with open(_env_path, "r", encoding="utf-8") as _f:
        for _line in _f:
            _line = _line.strip()
            if _line and not _line.startswith("#") and "=" in _line:
                _k, _v = _line.split("=", 1)
                os.environ.setdefault(_k.strip(), _v.strip().strip("'\""))

from agent import (
    AUDIT_FILE,
    AUDIT_HMAC_KEY,
    HOST_PORTS,
    NODES,
    SIEM_ENABLED,
    SIEM_HOST,
    SIEM_PORT,
    ask_agent,
    log_audit,
    verify_audit_chain,
)

# Настройки сервера и безопасности (подгружаются из .env)
SERVER_HOST = os.getenv("SERVER_HOST", "0.0.0.0").strip()
SERVER_PORT = int(os.getenv("SERVER_PORT", "8000"))
WATCHDOG_ENABLED = os.getenv("WATCHDOG_ENABLED", "false").strip().lower() in ("1", "true", "yes")
API_AUTH_TOKEN = os.getenv("API_AUTH_TOKEN", "").strip()
WEBHOOK_HMAC_SECRET = os.getenv("WEBHOOK_HMAC_SECRET", "").strip()

TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "").strip()
TG_ALLOWED_CHAT_IDS = {
    int(cid.strip())
    for cid in os.getenv("TG_ALLOWED_CHAT_IDS", "").split(",")
    if cid.strip().lstrip("-").isdigit()
}
APPROVAL_TIMEOUT_SEC = 300               # 5 минут на подтверждение дежурным инженером
WATCHDOG_INTERVAL_SEC = 15               # Проверка сайта каждые 15 секунд
WATCHDOG_COOLDOWN_NORMAL_SEC = 60        # Пауза после успешного восстановления (RESOLVED)
WATCHDOG_COOLDOWN_UNREACHABLE_SEC = 30   # Повторная проверка каждые 30с, если ВМ выключена
WATCHDOG_COOLDOWN_MANUAL_SEC = 300       # Пауза 5 мин, если требуется ручная правка конфига/кода

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sre_state.db")

CLUSTER_LOCK = threading.Lock()
ACTIVE_INCIDENT_ID: Optional[str] = None
WATCHDOG_COOLDOWN_UNTIL = 0.0
CLUSTER_IN_FAILURE = False
UNREACHABLE_NOTIFIED = False

ACTIVE_EVENTS: Dict[str, threading.Event] = {}
EVENTS_LOCK = threading.Lock()

# Telegram работает через системный прокси VPN, а локальные проверки кластера — напрямую
tg_http = httpx.Client(trust_env=True, timeout=25.0)
local_http = httpx.Client(trust_env=False, timeout=5.0)


# ==========================================
# АУТЕНТИФИКАЦИЯ HTTP-ЭНДПОИНТОВ (ZERO TRUST)
# ==========================================

async def verify_api_auth(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    path = request.url.path

    if not API_AUTH_TOKEN:
        log_audit(
            "SECURITY",
            "AUTH_FAILED",
            host="api",
            client_ip=client_ip,
            path=path,
            reason="API_AUTH_TOKEN не задан в конфигурации сервера",
        )
        raise HTTPException(status_code=503, detail="API_AUTH_TOKEN не настроен на сервере.")

    auth_header = request.headers.get("Authorization", "").strip()
    api_key_header = request.headers.get("X-API-Key", "").strip()
    provided_token = ""

    if auth_header.lower().startswith("bearer "):
        provided_token = auth_header[7:].strip()
    elif api_key_header:
        provided_token = api_key_header

    if not provided_token or not hmac.compare_digest(provided_token, API_AUTH_TOKEN):
        log_audit(
            "SECURITY",
            "AUTH_FAILED",
            host="api",
            client_ip=client_ip,
            path=path,
            reason="Отсутствует или неверный Bearer/X-API-Key токен",
        )
        raise HTTPException(
            status_code=401,
            detail="Неавторизованный запрос: передайте валидный заголовок Authorization: Bearer <token>.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    sig_header = request.headers.get("X-Signature-256", "").strip()
    if sig_header and WEBHOOK_HMAC_SECRET:
        raw_body = await request.body()
        expected_sig = "sha256=" + hmac.new(
            WEBHOOK_HMAC_SECRET.encode("utf-8"), raw_body, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig_header, expected_sig):
            log_audit(
                "SECURITY",
                "AUTH_FAILED",
                host="api",
                client_ip=client_ip,
                path=path,
                reason="Неверная HMAC-SHA256 подпись тела запроса (X-Signature-256)",
            )
            raise HTTPException(status_code=401, detail="Неверная криптографическая подпись X-Signature-256.")


# ==========================================
# ПЕРСИСТЕНТНОЕ ХРАНИЛИЩЕ ТИКЕТОВ (SQLite)
# ==========================================

class TicketStore:
    """Хранит состояние всех тикетов подтверждения на диске, переживая перезапуски сервера."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.Lock()
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def init_db(self):
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    host TEXT NOT NULL,
                    target_ip TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    command TEXT NOT NULL,
                    status TEXT NOT NULL,
                    approver TEXT,
                    tg_text TEXT,
                    tg_messages TEXT DEFAULT '[]',
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    resolved_at REAL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_approvals_created ON approvals(created_at DESC);")

    def create_ticket(
        self,
        approval_id: str,
        incident_id: str,
        host: str,
        target_ip: str,
        reason: str,
        command: str,
        tg_text: str,
        timeout_sec: int,
    ):
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, incident_id, host, target_ip, reason, command,
                    status, approver, tg_text, tg_messages, created_at, expires_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', NULL, ?, '[]', ?, ?, NULL)
                """,
                (approval_id, incident_id, host, target_ip, reason, command, tg_text, now, now + timeout_sec),
            )

    def attach_tg_messages(self, approval_id: str, tg_messages: list):
        serialized = json.dumps(tg_messages)
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE approvals SET tg_messages = ? WHERE approval_id = ?",
                (serialized, approval_id),
            )

    def get_ticket(self, approval_id: str) -> Optional[dict]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
            return dict(row) if row else None

    def resolve_ticket(self, approval_id: str, status: str, approver: str) -> Optional[dict]:
        now = time.time()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, approver = ?, resolved_at = ?
                WHERE approval_id = ? AND status = 'PENDING'
                """,
                (status, approver, now, approval_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
            return dict(row) if row else None

    def recover_interrupted_tickets(self) -> List[dict]:
        now = time.time()
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM approvals WHERE status = 'PENDING'").fetchall()
            if not rows:
                return []
            conn.execute(
                """
                UPDATE approvals
                SET status = 'INTERRUPTED', approver = 'system:server_restart', resolved_at = ?
                WHERE status = 'PENDING'
                """,
                (now,),
            )
            return [dict(r) for r in rows]

    def list_tickets(self, limit: int = 12) -> List[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]


ticket_store = TicketStore(DB_FILE)


# ==========================================
# ЕДИНАЯ ТОЧКА ЗАПУСКА РАССЛЕДОВАНИЯ
# ==========================================

def trigger_incident(source: str, query: str) -> dict:
    global ACTIVE_INCIDENT_ID

    if not CLUSTER_LOCK.acquire(blocking=False):
        log_audit(
            "DEDUP-" + uuid.uuid4().hex[:6],
            "ALERT_DEDUPLICATED",
            source=source,
            active_incident=ACTIVE_INCIDENT_ID,
            query=query,
        )
        return {
            "status": "deduplicated",
            "message": "Расследование по кластеру уже выполняется.",
            "active_incident": ACTIVE_INCIDENT_ID,
        }

    incident_id = f"INC-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
    ACTIVE_INCIDENT_ID = incident_id

    def worker():
        global ACTIVE_INCIDENT_ID, WATCHDOG_COOLDOWN_UNTIL, CLUSTER_IN_FAILURE, UNREACHABLE_NOTIFIED
        result_status = "UNKNOWN"
        try:
            def smart_notify(inc_id: str, status: str, report: str):
                global UNREACHABLE_NOTIFIED
                if status == "HOST_UNREACHABLE" and source == "watchdog":
                    if UNREACHABLE_NOTIFIED:
                        return
                    UNREACHABLE_NOTIFIED = True
                else:
                    UNREACHABLE_NOTIFIED = False
                chatops_notify_handler(inc_id, status, report)

            res = ask_agent(
                user_query=query,
                approval_handler=chatops_approval_handler,
                notify_handler=smart_notify,
                source=source,
                incident_id=incident_id,
            )
            result_status = res.get("status", "UNKNOWN")
        finally:
            ACTIVE_INCIDENT_ID = None
            if result_status == "RESOLVED":
                CLUSTER_IN_FAILURE = False
                UNREACHABLE_NOTIFIED = False
                WATCHDOG_COOLDOWN_UNTIL = time.time() + WATCHDOG_COOLDOWN_NORMAL_SEC
            elif result_status == "HOST_UNREACHABLE":
                CLUSTER_IN_FAILURE = True
                WATCHDOG_COOLDOWN_UNTIL = time.time() + WATCHDOG_COOLDOWN_UNREACHABLE_SEC
            elif result_status in ("MANUAL_ACTION_REQUIRED", "REMEDIATION_REJECTED", "LLM_UNAVAILABLE"):
                CLUSTER_IN_FAILURE = True
                WATCHDOG_COOLDOWN_UNTIL = time.time() + WATCHDOG_COOLDOWN_MANUAL_SEC
            else:
                WATCHDOG_COOLDOWN_UNTIL = time.time() + WATCHDOG_COOLDOWN_NORMAL_SEC
            CLUSTER_LOCK.release()

    threading.Thread(target=worker, daemon=True).start()
    return {
        "status": "accepted",
        "incident_id": incident_id,
        "source": source,
        "parsed_query": query,
    }


# ==========================================
# ФОНОВЫЙ АВТОМАТИЧЕСКИЙ МОНИТОРИНГ (WATCHDOG)
# ==========================================

def watchdog_loop():
    global CLUSTER_IN_FAILURE, UNREACHABLE_NOTIFIED
    print(f"[WATCHDOG] Запущен резервный HTTP-мониторинг http://192.168.56.11 (интервал {WATCHDOG_INTERVAL_SEC}с)...")
    while True:
        time.sleep(WATCHDOG_INTERVAL_SEC)
        if CLUSTER_LOCK.locked() or time.time() < WATCHDOG_COOLDOWN_UNTIL:
            continue

        try:
            resp = local_http.get("http://192.168.56.11")
            if resp.status_code == 200:
                if CLUSTER_IN_FAILURE:
                    CLUSTER_IN_FAILURE = False
                    UNREACHABLE_NOTIFIED = False
                    print("\n[WATCHDOG] Кластер восстановился самостоятельно (HTTP 200 OK).")
                    if TG_BOT_TOKEN and TG_ALLOWED_CHAT_IDS:
                        tg_broadcast("🟢 <b>Кластер восстановился:</b> сайт <code>http://192.168.56.11</code> снова отвечает <b>200 OK</b>.")
            else:
                CLUSTER_IN_FAILURE = True
                reason = f"HTTP {resp.status_code} ({resp.text.strip()[:80]})"
                print(f"\n[WATCHDOG] Обнаружен сбой: {reason}")
                trigger_incident("watchdog", f"Автоматический мониторинг зафиксировал сбой сайта: {reason}")
        except Exception as e:
            CLUSTER_IN_FAILURE = True
            reason = f"{type(e).__name__}: {e}"
            print(f"\n[WATCHDOG] Сайт недоступен: {reason}")
            trigger_incident("watchdog", f"Автоматический мониторинг: сайт http://192.168.56.11 недоступен ({reason})")


# ==========================================
# БЫСТРАЯ ПРОВЕРКА УЗЛОВ ПО ПОРТАМ (/nodes)
# ==========================================

def check_tcp_port(ip: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def format_nodes_health() -> str:
    lines = ["🖥 <b>Состояние узлов кластера РЕД ОС 8:</b>\n"]
    for host, ip in NODES.items():
        ssh_ok = check_tcp_port(ip, 22)
        svc_port = int(HOST_PORTS[host])
        svc_ok = check_tcp_port(ip, svc_port) if ssh_ok else False

        if not ssh_ok:
            lines.append(f"🔴 <code>{host}</code> ({ip}): <b>ВЫКЛЮЧЕН / НЕДОСТУПЕН</b> (SSH :22 закрыт)")
        elif not svc_ok:
            lines.append(f"🟡 <code>{host}</code> ({ip}): ОС онлайн, но сервис <b>:{svc_port} недоступен</b>")
        else:
            lines.append(f"🟢 <code>{host}</code> ({ip}): <b>OK</b> (SSH :22, сервис :{svc_port})")
    return "\n".join(lines)


# ==========================================
# ИНТЕГРАЦИЯ С TELEGRAM (ChatOps + Команды)
# ==========================================

def tg_api(method: str, payload: dict) -> Optional[dict]:
    if not TG_BOT_TOKEN:
        return None
    url = f"https://api.telegram.org/bot{TG_BOT_TOKEN}/{method}"
    try:
        resp = tg_http.post(url, json=payload)
        data = resp.json()
        if not data.get("ok"):
            print(f"[TG_ERROR] {method}: {data}")
        return data
    except Exception as e:
        print(f"[TG_EXCEPTION] {method}: {e}")
        return None


def tg_broadcast(text: str, reply_markup: Optional[dict] = None) -> list:
    sent_messages = []
    for chat_id in TG_ALLOWED_CHAT_IDS:
        payload = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        res = tg_api("sendMessage", payload)
        if res and res.get("ok"):
            sent_messages.append([chat_id, res["result"]["message_id"]])
    return sent_messages


def update_ticket_cards(ticket: dict, verdict_html: str):
    base_text = ticket.get("tg_text") or ""
    try:
        sent_msgs = json.loads(ticket.get("tg_messages") or "[]")
    except json.JSONDecodeError:
        sent_msgs = []

    for chat_id, msg_id in sent_msgs:
        tg_api("editMessageText", {
            "chat_id": chat_id,
            "message_id": msg_id,
            "text": f"{base_text}\n\nСтатус: {verdict_html}",
            "parse_mode": "HTML",
        })


def resolve_approval(approval_id: str, approved: bool, approver: str) -> Tuple[bool, str]:
    new_status = "APPROVED" if approved else "REJECTED"
    ticket = ticket_store.resolve_ticket(approval_id, new_status, approver)
    if not ticket:
        existing = ticket_store.get_ticket(approval_id)
        if not existing:
            return False, "Тикет не найден в базе."
        return False, f"Тикет уже закрыт ({existing['status']})."

    with EVENTS_LOCK:
        ev = ACTIVE_EVENTS.get(approval_id)
    if ev is not None:
        ev.set()

    safe_approver = html.escape(approver)
    verdict = f"✅ <b>ПОДТВЕРЖДЕНО</b> ({safe_approver})" if approved else f"❌ <b>ОТКЛОНЕНО</b> ({safe_approver})"
    update_ticket_cards(ticket, verdict)
    return True, "Решение сохранено в БД"


def chatops_approval_handler(incident_id: str, host: str, target_ip: str, reason: str, exec_cmd: str) -> Tuple[bool, str, str]:
    approval_id = uuid.uuid4().hex[:8]
    event = threading.Event()

    tg_text = (
        f"🚨 <b>ТРЕБУЕТСЯ ПОДТВЕРЖДЕНИЕ SRE-АГЕНТА</b>\n"
        f"<b>Инцидент:</b> <code>{html.escape(incident_id)}</code>\n"
        f"<b>Узел:</b> <code>{html.escape(host)}</code> ({html.escape(target_ip)})\n"
        f"<b>Причина:</b> {html.escape(reason)}\n"
        f"<b>Команда:</b> <code>{html.escape(exec_cmd)}</code>\n"
        f"<b>ID запроса:</b> <code>{approval_id}</code>"
    )
    keyboard = {
        "inline_keyboard": [[
            {"text": "✅ Выполнить", "callback_data": f"approve:{approval_id}"},
            {"text": "❌ Отклонить", "callback_data": f"reject:{approval_id}"},
        ]]
    }

    ticket_store.create_ticket(
        approval_id=approval_id,
        incident_id=incident_id,
        host=host,
        target_ip=target_ip,
        reason=reason,
        command=exec_cmd,
        tg_text=tg_text,
        timeout_sec=APPROVAL_TIMEOUT_SEC,
    )
    with EVENTS_LOCK:
        ACTIVE_EVENTS[approval_id] = event

    print(f"\n[APPROVAL_REQUIRED] ID={approval_id} (SQLite) | {host} ({target_ip}) | cmd='{exec_cmd}'")
    if TG_BOT_TOKEN and TG_ALLOWED_CHAT_IDS:
        sent = tg_broadcast(tg_text, reply_markup=keyboard)
        ticket_store.attach_tg_messages(approval_id, sent)
        print(f"[TG] Карточка подтверждения отправлена в {len(sent)} чат(ов).")

    completed = event.wait(timeout=APPROVAL_TIMEOUT_SEC)
    with EVENTS_LOCK:
        ACTIVE_EVENTS.pop(approval_id, None)

    if not completed:
        timed_out_ticket = ticket_store.resolve_ticket(approval_id, "TIMEOUT", "system:timeout")
        if timed_out_ticket:
            update_ticket_cards(timed_out_ticket, "⏱ <b>ИСТЕКЛО ВРЕМЯ ОЖИДАНИЯ</b>")
        return False, "timeout_expired", approval_id

    saved = ticket_store.get_ticket(approval_id) or {}
    approved = saved.get("status") == "APPROVED"
    approver = saved.get("approver") or "unknown"
    return approved, approver, approval_id


def chatops_notify_handler(incident_id: str, status: str, report: str):
    if not (TG_BOT_TOKEN and TG_ALLOWED_CHAT_IDS):
        return
    icons = {
        "RESOLVED": "✅",
        "FALSE_ALARM": "ℹ️",
        "HOST_UNREACHABLE": "🔴",
        "MANUAL_ACTION_REQUIRED": "🛠",
        "REMEDIATION_REJECTED": "🚫",
        "LLM_UNAVAILABLE": "🔌",
    }
    icon = icons.get(status, "⚠️")
    msg = (
        f"{icon} <b>Отчёт по инциденту</b> <code>{html.escape(incident_id)}</code> "
        f"(<b>{html.escape(status)}</b>)\n\n{html.escape(report)}"
    )
    tg_broadcast(msg[:4000])


def format_tickets_for_telegram(limit: int = 10) -> str:
    tickets = ticket_store.list_tickets(limit)
    if not tickets:
        return "🎫 Персистентная база тикетов <code>sre_state.db</code> пока пуста."

    badges = {
        "PENDING": "⏳",
        "APPROVED": "✅",
        "REJECTED": "❌",
        "TIMEOUT": "⏱",
        "INTERRUPTED": "🔄",
    }
    rows = ["🎫 <b>История тикетов из SQLite (sre_state.db):</b>\n"]
    for t in tickets:
        ts = datetime.fromtimestamp(t["created_at"]).strftime("%d.%m %H:%M:%S")
        badge = badges.get(t["status"], "•")
        req_id = html.escape(t["approval_id"])
        inc_id = html.escape(t["incident_id"])
        host = html.escape(t["host"])
        cmd = html.escape(t["command"])
        op = html.escape(t["approver"] or "ожидает")
        rows.append(
            f"• <code>{ts}</code> {badge} <code>{req_id}</code> [{inc_id}] "
            f"<b>{host}</b>: <code>{cmd}</code> ({op})"
        )
    return "\n".join(rows)


def format_audit_for_telegram(limit: int = 12) -> str:
    if not os.path.exists(AUDIT_FILE):
        return "📋 Журнал аудита <code>audit.jsonl</code> пока пуст."
    with open(AUDIT_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()[-limit:]

    rows = ["📋 <b>Последние записи аудита:</b>\n"]
    for line in lines:
        try:
            rec = json.loads(line)
            ts = html.escape(rec.get("timestamp", "")[11:19])
            inc = html.escape(rec.get("incident_id", ""))
            ev = rec.get("event", "")
            if ev == "REMEDIATION_DECISION":
                verdict = "✅" if rec.get("approved") else "❌"
                req_id = html.escape(rec.get("approval_id", "n/a"))
                op = html.escape(rec.get("operator", ""))
                cmd = html.escape(rec.get("command", ""))
                rows.append(f"• <code>{ts}</code> [{inc}] {verdict} тикет <code>{req_id}</code> ({op}): <code>{cmd}</code>")
            elif ev == "ALERT_RESOLVED":
                summary = html.escape(rec.get("summary", ""))
                rows.append(f"• <code>{ts}</code> 🟢 <b>ALERT_RESOLVED</b>: {summary}")
            elif ev == "AUTH_FAILED":
                ip = html.escape(rec.get("client_ip", ""))
                path = html.escape(rec.get("path", ""))
                rows.append(f"• <code>{ts}</code> ⛔ <b>AUTH_FAILED</b> с <code>{ip}</code> на <code>{path}</code>")
            elif ev == "SESSION_END":
                st = html.escape(rec.get("status", ""))
                dur = rec.get("duration_sec", 0)
                rows.append(f"• <code>{ts}</code> [{inc}] Итог: <b>{st}</b> ({dur}с)")
            elif ev == "SESSION_START":
                src = html.escape(rec.get("source", ""))
                rows.append(f"• <code>{ts}</code> [{inc}] Старт ({src})")
        except json.JSONDecodeError:
            continue
    return "\n".join(rows) if len(rows) > 1 else "📋 Значимых событий пока нет."


def format_verify_for_telegram() -> str:
    res = verify_audit_chain()
    if res["valid"]:
        mode = "HMAC-SHA256" if res["hmac_protected"] else "SHA-256"
        return (
            f"🛡 <b>Целостность журнала аудита подтверждена ({mode})</b>\n"
            f"• Всего строк: <b>{res['total_records']}</b>\n"
            f"• Защищено цепочкой хешей: <b>{res['chained_records']}</b>\n"
            f"• Архивных записей до включения цепочки: <b>{res['legacy_records']}</b>"
        )
    errs = "\n".join(f"• {html.escape(e)}" for e in res["errors"][:5])
    return f"🚨 <b>ОБНАРУЖЕНО НАРУШЕНИЕ ЦЕЛОСТНОСТИ АУДИТА!</b>\n{errs}"


def telegram_polling_loop():
    offset = 0
    print("[TG] Запущен цикл опроса Telegram Bot API (Long Polling)...")
    while True:
        data = tg_api("getUpdates", {"offset": offset, "timeout": 20, "allowed_updates": ["callback_query", "message"]})
        if not data or not data.get("ok"):
            time.sleep(3)
            continue

        for update in data.get("result", []):
            offset = update["update_id"] + 1

            cb = update.get("callback_query")
            if cb:
                cb_id = cb["id"]
                from_user = cb.get("from", {})
                chat_id = cb.get("message", {}).get("chat", {}).get("id")
                user_id = from_user.get("id")
                username = from_user.get("username") or from_user.get("first_name") or str(user_id)
                cb_data = cb.get("data", "")

                if chat_id not in TG_ALLOWED_CHAT_IDS and user_id not in TG_ALLOWED_CHAT_IDS:
                    tg_api("answerCallbackQuery", {
                        "callback_query_id": cb_id,
                        "text": "⛔ Отказано: ваш аккаунт не в списке дежурных инженеров.",
                        "show_alert": True,
                    })
                    continue

                if ":" in cb_data:
                    action, approval_id = cb_data.split(":", 1)
                    approved = action == "approve"
                    approver_label = f"tg:@{username} ({user_id})"
                    ok, note = resolve_approval(approval_id, approved, approver_label)
                    tg_api("answerCallbackQuery", {
                        "callback_query_id": cb_id,
                        "text": note if ok else f"Не выполнено: {note}",
                    })
                continue

            msg = update.get("message")
            if msg and msg.get("text"):
                chat_id = msg.get("chat", {}).get("id")
                from_user = msg.get("from", {})
                user_id = from_user.get("id")
                username = from_user.get("username") or from_user.get("first_name") or str(user_id)
                text = msg["text"].strip()

                if chat_id not in TG_ALLOWED_CHAT_IDS and user_id not in TG_ALLOWED_CHAT_IDS:
                    continue

                if text.startswith("/start"):
                    tg_api("sendMessage", {
                        "chat_id": chat_id,
                        "text": (
                            "🤖 <b>SRE-агент РЕД ОС 8 активен</b>\n"
                            "• Мониторинг: Prometheus + Alertmanager (вебхуки).\n"
                            "• <code>/nodes</code> — быстрая проверка доступности всех 3 серверов.\n"
                            "• <code>/check</code> или любой текст — полная ИИ-диагностика кластера.\n"
                            "• <code>/tickets</code> — персистентная история тикетов из SQLite.\n"
                            "• <code>/audit</code> — журнал действий и аудита.\n"
                            "• <code>/verify</code> — проверка криптографической целостности аудита.\n"
                            "• <code>/status</code> — текущее состояние агента."
                        ),
                        "parse_mode": "HTML",
                    })
                elif text.startswith("/nodes"):
                    tg_api("sendMessage", {
                        "chat_id": chat_id,
                        "text": format_nodes_health(),
                        "parse_mode": "HTML",
                    })
                elif text.startswith("/tickets"):
                    tg_api("sendMessage", {
                        "chat_id": chat_id,
                        "text": format_tickets_for_telegram(10),
                        "parse_mode": "HTML",
                    })
                elif text.startswith("/verify"):
                    tg_api("sendMessage", {
                        "chat_id": chat_id,
                        "text": format_verify_for_telegram(),
                        "parse_mode": "HTML",
                    })
                elif text.startswith("/status"):
                    if CLUSTER_LOCK.locked():
                        state_txt = f"занят инцидентом <code>{ACTIVE_INCIDENT_ID}</code>"
                    else:
                        mode_txt = "Prometheus + Watchdog" if WATCHDOG_ENABLED else "Prometheus Alertmanager"
                        state_txt = f"свободен, принимает алерты ({mode_txt})"
                    tg_api("sendMessage", {
                        "chat_id": chat_id,
                        "text": f"📡 Статус агента: {state_txt}.",
                        "parse_mode": "HTML",
                    })
                elif text.startswith("/audit"):
                    tg_api("sendMessage", {
                        "chat_id": chat_id,
                        "text": format_audit_for_telegram(12),
                        "parse_mode": "HTML",
                    })
                else:
                    query = "Ручная проверка кластера по команде из Telegram" if text.startswith("/check") else text
                    res = trigger_incident(f"tg:@{username}", query)
                    if res["status"] == "accepted":
                        tg_api("sendMessage", {
                            "chat_id": chat_id,
                            "text": f"🔍 Запущена диагностика (<code>{res['incident_id']}</code>)...",
                            "parse_mode": "HTML",
                        })
                    else:
                        tg_api("sendMessage", {
                            "chat_id": chat_id,
                            "text": f"⏳ Агент уже разбирает инцидент <code>{res['active_incident']}</code>.",
                            "parse_mode": "HTML",
                        })


# ==========================================
# ПАРСЕРЫ ВХОДЯЩИХ ВЕБХУКОВ И FASTAPI
# ==========================================

def parse_alertmanager_payload(payload: dict) -> Optional[Tuple[bool, str]]:
    """Возвращает (has_firing, formatted_text) для пакетов Prometheus Alertmanager."""
    alerts = payload.get("alerts")
    if not isinstance(alerts, list) or not alerts:
        return None

    firing_items = []
    resolved_items = []
    for alert in alerts[:5]:
        status = alert.get("status", "firing").lower()
        labels = alert.get("labels", {})
        annotations = alert.get("annotations", {})
        name = labels.get("alertname", "PrometheusAlert")
        host = labels.get("host", "")
        instance = labels.get("instance", "")
        svc = labels.get("name", "")
        target = f"{host} ({instance})".strip() if host else instance
        desc = annotations.get("summary") or annotations.get("description") or ""
        entry = f"{name} [{target}] {svc}: {desc}".strip()
        if status == "resolved":
            resolved_items.append(entry)
        else:
            firing_items.append(entry)

    if firing_items:
        return True, "Входящий алерт Prometheus Alertmanager: " + "; ".join(firing_items)
    return False, "; ".join(resolved_items)


def extract_alert_text(payload: dict) -> Tuple[str, str]:
    for key in ("query", "message", "text", "alert", "problem"):
        if payload.get(key):
            source = payload.get("source", "webhook")
            return str(source), str(payload[key])

    return "webhook", f"Входящий инцидент мониторинга: {json.dumps(payload, ensure_ascii=False)[:300]}"


class ApprovalRequest(BaseModel):
    approved: bool
    operator: str = "http_operator"


@asynccontextmanager
async def lifespan(app: FastAPI):
    interrupted = ticket_store.recover_interrupted_tickets()
    if interrupted:
        print(f"[SQLITE] Восстановление после рестарта: закрыто {len(interrupted)} зависших тикетов.")
        if TG_BOT_TOKEN and TG_ALLOWED_CHAT_IDS:
            for t in interrupted:
                update_ticket_cards(t, "🔄 <b>ПРЕРВАНО РЕСТАРТОМ СЕРВЕРА</b> (ожидается новая проверка)")

    chain_status = verify_audit_chain()
    print(
        f"[SECURITY] API Auth={'ON' if API_AUTH_TOKEN else 'OFF'} | "
        f"Audit HMAC={'ON' if AUDIT_HMAC_KEY else 'SHA-256'} (valid={chain_status['valid']}) | "
        f"SIEM={'ON -> ' + SIEM_HOST + ':' + str(SIEM_PORT) if SIEM_ENABLED else 'OFF'}"
    )

    if WATCHDOG_ENABLED:
        threading.Thread(target=watchdog_loop, daemon=True).start()
    else:
        print("[WATCHDOG] Локальный Watchdog отключён (активен внешний мониторинг Prometheus Alertmanager).")

    if TG_BOT_TOKEN and TG_ALLOWED_CHAT_IDS:
        threading.Thread(target=telegram_polling_loop, daemon=True).start()
    else:
        print("[INFO] TG_BOT_TOKEN или TG_ALLOWED_CHAT_IDS не заданы — Telegram отключён.")
    yield


app = FastAPI(title="RED OS 8 Autonomous SRE Agent API", version="1.6.1", lifespan=lifespan)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "cluster_busy": CLUSTER_LOCK.locked(),
        "active_incident": ACTIVE_INCIDENT_ID,
        "watchdog_enabled": WATCHDOG_ENABLED,
        "telegram_enabled": bool(TG_BOT_TOKEN and TG_ALLOWED_CHAT_IDS),
        "auth_enabled": bool(API_AUTH_TOKEN),
        "siem_enabled": SIEM_ENABLED,
        "audit_chain_valid": verify_audit_chain()["valid"],
    }


@app.post("/webhook/alert", status_code=202, dependencies=[Depends(verify_api_auth)])
async def receive_alert(request: Request):
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Ожидается валидный JSON")

    am_parsed = parse_alertmanager_payload(payload)
    if am_parsed is not None:
        has_firing, summary_text = am_parsed
        if not has_firing:
            log_audit("ALERTMANAGER", "ALERT_RESOLVED", source="alertmanager", summary=summary_text)
            print(f"\n[ALERTMANAGER] Получено уведомление об устранении сбоя: {summary_text}")
            if TG_BOT_TOKEN and TG_ALLOWED_CHAT_IDS:
                tg_broadcast(f"🟢 <b>Alertmanager: сбой устранён</b>\n<code>{html.escape(summary_text)}</code>")
            return {"status": "resolved_logged", "source": "alertmanager", "summary": summary_text}
        return trigger_incident("alertmanager", summary_text)

    source, query = extract_alert_text(payload)
    return trigger_incident(source, query)


@app.post("/approval/{approval_id}", dependencies=[Depends(verify_api_auth)])
def http_approve(approval_id: str, body: ApprovalRequest):
    ok, note = resolve_approval(approval_id, body.approved, f"api:{body.operator}")
    if not ok:
        raise HTTPException(status_code=404, detail=note)
    return {"status": "ok", "approval_id": approval_id, "approved": body.approved}


@app.get("/tickets", dependencies=[Depends(verify_api_auth)])
def get_tickets(limit: int = 20):
    return {"tickets": ticket_store.list_tickets(limit)}


@app.get("/audit", dependencies=[Depends(verify_api_auth)])
def get_audit(limit: int = 20):
    if not os.path.exists(AUDIT_FILE):
        return {"records": []}
    with open(AUDIT_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()[-limit:]
    records = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return {"records": records}


@app.get("/audit/verify", dependencies=[Depends(verify_api_auth)])
def audit_verify_endpoint():
    return verify_audit_chain()


if __name__ == "__main__":
    uvicorn.run(app, host=SERVER_HOST, port=SERVER_PORT)
