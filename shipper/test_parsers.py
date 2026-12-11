"""Run with: pip install pytest && pytest -q
The sample lines are EXAMPLES of the expected format. Replace them with real lines
from your own logs as soon as you have them."""
from parsers import parse_cowrie, parse_opencanary, make_event_id
import json

HTTP_GET = '{"dst_host": "192.168.56.20", "dst_port": 80, "local_time": "2026-12-09 14:02:11.123456", "logdata": {"HOSTNAME": "192.168.56.20", "PATH": "/admin", "SKIN": "basicLogin", "USERAGENT": "curl/8.5.0"}, "logtype": 3000, "node_id": "opencanary-1", "src_host": "192.168.56.10", "src_port": 44321, "utc_time": "2026-12-09 14:02:11.123456"}'
HTTP_POST = '{"dst_host": "192.168.56.20", "dst_port": 80, "logdata": {"HOSTNAME": "192.168.56.20", "PASSWORD": "admin123", "PATH": "/index.html", "USERAGENT": "curl/8.5.0", "USERNAME": "admin"}, "logtype": 3001, "node_id": "opencanary-1", "src_host": "192.168.56.10", "src_port": 44322, "utc_time": "2026-12-09 14:02:12.000000"}'
BOOT = '{"logtype": 1001, "logdata": {"msg": "boot"}}'
COWRIE_FAIL = '{"eventid": "cowrie.login.failed", "username": "root", "password": "123456", "timestamp": "2026-12-09T14:05:00.000000Z", "src_ip": "192.168.56.10", "session": "a1b2c3d4"}'
COWRIE_CMD = '{"eventid": "cowrie.command.input", "input": "uname -a", "timestamp": "2026-12-09T14:05:09.000000Z", "src_ip": "192.168.56.10", "session": "a1b2c3d4"}'
COWRIE_OTHER = '{"eventid": "cowrie.client.version", "version": "SSH-2.0-OpenSSH_9.6", "timestamp": "2026-12-09T14:05:00.000000Z", "src_ip": "192.168.56.10", "session": "a1b2c3d4"}'


def test_http_get():
    e = parse_opencanary(json.loads(HTTP_GET), HTTP_GET)
    assert e["service"] == "http" and e["event_type"] == "http_request"
    assert e["source_ip"] == "192.168.56.10"
    assert e["timestamp"] == "2026-12-09T14:02:11.123456Z"
    assert e["details"]["method"] == "GET" and e["details"]["path"] == "/admin"


def test_http_post_login():
    e = parse_opencanary(json.loads(HTTP_POST), HTTP_POST)
    assert e["event_type"] == "http_login_attempt"
    assert e["details"]["method"] == "POST"
    assert e["details"]["username"] == "admin" and e["details"]["password"] == "admin123"


def test_opencanary_ignores_internal():
    assert parse_opencanary(json.loads(BOOT), BOOT) is None


def test_cowrie_events():
    f = parse_cowrie(json.loads(COWRIE_FAIL), COWRIE_FAIL)
    assert f["event_type"] == "ssh_login_failed" and f["details"]["username"] == "root"
    c = parse_cowrie(json.loads(COWRIE_CMD), COWRIE_CMD)
    assert c["event_type"] == "ssh_command" and c["details"]["command"] == "uname -a"
    assert parse_cowrie(json.loads(COWRIE_OTHER), COWRIE_OTHER) is None


def test_event_id_is_deterministic():
    assert make_event_id(HTTP_GET) == make_event_id(HTTP_GET + "\n")
    assert make_event_id(HTTP_GET) != make_event_id(HTTP_POST)
