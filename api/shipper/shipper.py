#!/usr/bin/env python3
"""HoneyGuard log shipper.

Tails a honeypot JSON log, normalizes each line, POSTs it to the Core API.
Same program runs on the OpenCanary VM (HG_SERVICE=http) and the Cowrie VM (HG_SERVICE=ssh).

- remembers its read position (survives restarts, handles log rotation)
- if the API is down, events are spooled to disk and retried
- event_id is deterministic, so replays/duplicates are harmless (API ignores duplicates)
"""
import json
import logging
import os
import sys
import time
from pathlib import Path

import requests

from parsers import PARSERS

SERVICE = os.environ["HG_SERVICE"]                 # "http" or "ssh"
LOG_PATH = Path(os.environ["HG_LOG_PATH"])
API_URL = os.environ["HG_API_URL"]                 # http://<core-ip>:8000/api/events
API_KEY = os.environ["HG_API_KEY"]
STATE_DIR = Path(os.environ.get("HG_STATE_DIR", "/var/lib/honeyguard"))
STATE_PATH = STATE_DIR / f"state-{SERVICE}.json"
SPOOL_PATH = STATE_DIR / f"spool-{SERVICE}.jsonl"
POLL_SECONDS = 0.5
SPOOL_RETRY_SECONDS = 15

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
log = logging.getLogger("shipper")

if SERVICE not in PARSERS:
    sys.exit(f"HG_SERVICE must be one of {list(PARSERS)}")
parse = PARSERS[SERVICE]

http = requests.Session()
http.headers.update({"X-API-Key": API_KEY})


def post(event: dict) -> bool:
    """True = done (delivered, duplicate, or permanently rejected). False = retry later."""
    try:
        r = http.post(API_URL, json=event, timeout=5)
    except requests.RequestException as exc:
        log.warning("API unreachable: %s", exc)
        return False
    if r.status_code in (200, 201):
        return True
    if r.status_code in (400, 422):
        log.error("event rejected (%s): %s", r.status_code, r.text[:200])
        return True  # retrying would never succeed
    log.warning("API returned %s", r.status_code)  # 401, 5xx...: keep the event
    return False


def spool(event: dict) -> None:
    with SPOOL_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")


def flush_spool() -> None:
    if not SPOOL_PATH.exists():
        return
    lines = [l for l in SPOOL_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
    remaining = []
    for i, l in enumerate(lines):
        try:
            ev = json.loads(l)
        except json.JSONDecodeError:
            continue
        if not post(ev):
            remaining = lines[i:]
            break
    if remaining:
        tmp = SPOOL_PATH.with_suffix(".tmp")
        tmp.write_text("\n".join(remaining) + "\n", encoding="utf-8")
        tmp.replace(SPOOL_PATH)
    else:
        SPOOL_PATH.unlink(missing_ok=True)


def handle(line: str) -> None:
    try:
        event = parse(json.loads(line), line)
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
        log.warning("invalid line skipped: %.120s", line.strip())
        return
    if event and not post(event):
        spool(event)


def load_state() -> dict:
    try:
        return json.loads(STATE_PATH.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(inode: int, offset: int) -> None:
    tmp = STATE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps({"inode": inode, "offset": offset}))
    tmp.replace(STATE_PATH)


def main() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state = load_state()
    f = None
    inode = None
    offset = 0
    unsaved = 0
    last_retry = 0.0
    log.info("shipper starting: service=%s log=%s api=%s", SERVICE, LOG_PATH, API_URL)

    while True:
        if f is None:
            try:
                f = LOG_PATH.open("r", encoding="utf-8", errors="replace")
            except FileNotFoundError:
                time.sleep(2)
                continue
            st = os.fstat(f.fileno())
            inode = st.st_ino
            same = state.get("inode") == inode and state.get("offset", 0) <= st.st_size
            offset = state["offset"] if same else 0
            f.seek(offset)
            log.info("reading from offset %d", offset)

        line = f.readline()
        if line.endswith("\n"):
            offset = f.tell()
            handle(line)
            unsaved += 1
            if unsaved >= 50:
                save_state(inode, offset)
                unsaved = 0
            continue
        if line:               # partial line: the honeypot is still writing it
            f.seek(offset)

        # idle
        if unsaved:
            save_state(inode, offset)
            unsaved = 0
        if time.time() - last_retry > SPOOL_RETRY_SECONDS:
            flush_spool()
            last_retry = time.time()
        try:
            st = os.stat(LOG_PATH)
            if st.st_ino != inode or st.st_size < offset:   # rotated or truncated
                log.info("log rotated, reopening")
                f.close()
                f = None
                state = {}
                continue
        except FileNotFoundError:
            pass
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
