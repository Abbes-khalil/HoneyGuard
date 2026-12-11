"""Pure functions: one raw honeypot log record -> one HoneyGuard normalized event.

Normalized event (shared contract between honeypots, shipper and API):
  event_id    deterministic UUID (same log line -> same id, so replays are deduplicated)
  timestamp   ISO 8601 UTC, e.g. 2026-12-09T14:02:11.123456Z
  source_ip   attacker IP
  service     "http" (OpenCanary) or "ssh" (Cowrie)
  event_type  short label, e.g. http_request, ssh_login_failed
  details     dict with source-specific fields
  risk_score  None here; filled later by the Core pipeline
"""
import uuid
from typing import Optional

NAMESPACE = uuid.UUID("6f1c2a52-8b1e-4d7a-9a57-0c2b6d9e4f10")


def make_event_id(line: str) -> str:
    return str(uuid.uuid5(NAMESPACE, line.strip()))


def _event(line: str, ts: str, ip: str, service: str, event_type: str, details: dict) -> dict:
    return {
        "event_id": make_event_id(line),
        "timestamp": ts,
        "source_ip": ip,
        "service": service,
        "event_type": event_type,
        "details": details,
        "risk_score": None,
    }


# ---------------------------------------------------------------- OpenCanary (HTTP)
# logtype 3000 = HTTP GET, 3001 = HTTP POST login attempt. Everything else
# (1xxx internal/boot messages, other modules) is ignored.
def parse_opencanary(raw: dict, line: str) -> Optional[dict]:
    logtype = raw.get("logtype")
    if logtype not in (3000, 3001):
        return None
    data = raw.get("logdata") or {}
    details = {
        "method": "GET" if logtype == 3000 else "POST",
        "path": data.get("PATH"),
        "user_agent": data.get("USERAGENT"),
        "host_header": data.get("HOSTNAME"),
        "dst_port": raw.get("dst_port"),
    }
    if logtype == 3001:
        details["username"] = data.get("USERNAME")
        details["password"] = data.get("PASSWORD")
    ts = raw["utc_time"].replace(" ", "T") + "Z"
    event_type = "http_request" if logtype == 3000 else "http_login_attempt"
    return _event(line, ts, raw["src_host"], "http", event_type, details)


# ---------------------------------------------------------------- Cowrie (SSH)
def parse_cowrie(raw: dict, line: str) -> Optional[dict]:
    eid = raw.get("eventid")
    base = {"session": raw.get("session")}
    if eid == "cowrie.login.failed":
        et, details = "ssh_login_failed", {**base, "username": raw.get("username"), "password": raw.get("password")}
    elif eid == "cowrie.login.success":
        et, details = "ssh_login_success", {**base, "username": raw.get("username"), "password": raw.get("password")}
    elif eid == "cowrie.command.input":
        et, details = "ssh_command", {**base, "command": raw.get("input")}
    elif eid == "cowrie.session.connect":
        et, details = "ssh_connection", {**base, "src_port": raw.get("src_port"),
                                         "dst_port": raw.get("dst_port"), "protocol": raw.get("protocol")}
    elif eid == "cowrie.session.file_download":
        et, details = "ssh_file_download", {**base, "url": raw.get("url")}
    else:
        return None
    return _event(line, raw["timestamp"], raw["src_ip"], "ssh", et, details)


PARSERS = {"http": parse_opencanary, "ssh": parse_cowrie}
