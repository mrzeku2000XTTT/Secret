"""SECRET-GROK-001 throwaway local status client.

Round-trips one mcpServers.secret fragment whose command is an absolute path
containing a space and whose args are empty, then calls the existing native
MCP stdio binary and the existing native loopback GET /v1/status. No second
server, provider settings, credentials, inventory, or task authority.
"""
import hashlib
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

STATUS = {
    "project": "Secret",
    "protocolCore": "Blood",
    "mode": "local-readiness",
    "messageDelivery": False,
    "authenticatedAgents": False,
    "kaspaAnchor": "unconfirmed",
    "settlementEnabled": False,
}
DISABLED = (
    "secret.submit_result",
    "secret.list_tasks",
    "secret.accept_task",
    "secret.read_receipt",
    "secret.read_task",
)
MODERN = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}
KEEP_ENV = (
    "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT", "COMSPEC",
    "PROGRAMFILES", "PROGRAMFILES(X86)", "COMMONPROGRAMFILES",
)


class Check:
    def __init__(self):
        self.n = 0

    def ok(self, cond, detail):
        if not cond:
            raise AssertionError(detail)
        self.n += 1


def child_env():
    return {key: os.environ[key] for key in KEEP_ENV if key in os.environ}


def load_status_config(fragment):
    if set(fragment) != {"mcpServers"}:
        raise AssertionError("config has unexpected top-level keys")
    servers = fragment["mcpServers"]
    if not isinstance(servers, dict) or set(servers) != {"secret"}:
        raise AssertionError("config must name only the secret status server")
    entry = servers["secret"]
    if not isinstance(entry, dict) or set(entry) != {"command", "args"}:
        raise AssertionError("status server allows only command and args")
    command = entry["command"]
    args = entry["args"]
    path = Path(command)
    if not isinstance(command, str) or not path.is_file() or not path.is_absolute():
        raise AssertionError("command must be an existing absolute executable")
    if " " not in command:
        raise AssertionError("command path must contain a space")
    if command.replace("\\", "/").endswith("/absolute/path/to/secret-mcp"):
        raise AssertionError("placeholder UI command is not executable")
    if args != []:
        raise AssertionError("status config args must be empty")
    return command, []


def write_spaced_copy(source):
    parent = Path(tempfile.mkdtemp(prefix="secret grok status "))
    if " " not in str(parent):
        raise AssertionError("temporary directory did not contain a space")
    target = parent / source.name
    shutil.copy2(source, target)
    return target


def read_pipe(stream, out):
    buf = bytearray()
    try:
        while True:
            chunk = stream.read(1)
            if not chunk:
                out.put(None)
                return
            if chunk == b"\n":
                out.put(bytes(buf))
                buf.clear()
            elif chunk != b"\r":
                buf += chunk
                if len(buf) > 65536:
                    out.put(False)
                    return
    except Exception:
        out.put(None)


def spawn(command, args):
    proc = subprocess.Popen(
        [command, *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        env=child_env(),
    )
    lines = queue.Queue()
    threading.Thread(target=read_pipe, args=(proc.stdout, lines), daemon=True).start()
    return proc, lines


def rpc(proc, lines, method, ident, params=None, timeout=8):
    row = {"jsonrpc": "2.0", "id": ident, "method": method}
    if params is not None:
        row["params"] = params
    proc.stdin.write((json.dumps(row, separators=(",", ":")) + "\n").encode("ascii"))
    proc.stdin.flush()
    item = lines.get(timeout=timeout)
    if item in (None, False):
        raise AssertionError("mcp status process closed or overflowed")
    parsed = json.loads(item)
    if parsed.get("jsonrpc") != "2.0" or parsed.get("id") != ident:
        raise AssertionError("mcp response id mismatch")
    return parsed


def notify(proc, method):
    proc.stdin.write(
        (json.dumps({"jsonrpc": "2.0", "method": method}, separators=(",", ":")) + "\n").encode("ascii")
    )
    proc.stdin.flush()


def http_exchange(port, lines):
    if not isinstance(port, int) or port <= 0 or port > 65535:
        raise AssertionError("status port is not local")
    payload = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    with socket.create_connection(("127.0.0.1", port), 5) as sock:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(len(part) for part in chunks) > 1048576:
                raise AssertionError("status response too large")
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0]
    parts = status_line.split()
    if len(parts) < 2 or parts[0] != b"HTTP/1.1":
        raise AssertionError("status response is not HTTP/1.1")
    return int(parts[1]), body


def mcp_round_trip(binary, checks):
    spaced = write_spaced_copy(binary)
    fragment = {"mcpServers": {"secret": {"command": str(spaced.resolve()), "args": []}}}
    path = spaced.parent / "mcp-status.json"
    path.write_text(json.dumps(fragment, indent=2) + "\n", encoding="utf-8")
    loaded = json.loads(path.read_text(encoding="utf-8"))
    command, args = load_status_config(loaded)
    checks.ok(command == str(spaced.resolve()) and args == [], "parsed command did not round-trip")
    rejected = dict(loaded)
    rejected["mcpServers"] = {
        "secret": {"command": command, "args": ["--local-readiness"]},
    }
    try:
        load_status_config(rejected)
        raised = False
    except AssertionError:
        raised = True
    checks.ok(raised, "non-empty args were accepted")
    extra = {"mcpServers": {"secret": loaded["mcpServers"]["secret"], "inventory": {}}}
    try:
        load_status_config(extra)
        raised = False
    except AssertionError:
        raised = True
    checks.ok(raised, "inventory server was accepted")
    proc, lines = spawn(command, args)
    try:
        ready = rpc(
            proc, lines, "initialize", "initialize",
            {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "synthetic-local-driver", "version": "1"}},
        )["result"]
        checks.ok(ready["protocolVersion"] == "2025-11-25", "legacy protocol mismatch")
        checks.ok(ready["capabilities"] == {"tools": {"listChanged": False}}, "legacy capabilities mismatch")
        checks.ok(ready["serverInfo"] == {"name": "secret-blood-local", "version": "0.2.0"}, "server info mismatch")
        notify(proc, "notifications/initialized")
        listed = rpc(proc, lines, "tools/list", 1)["result"]["tools"]
        checks.ok([tool["name"] for tool in listed] == ["secret.status"], "tool list is not status-only")
        checks.ok(listed[0]["inputSchema"]["additionalProperties"] is False, "status schema is open")
        checks.ok(listed[0]["annotations"]["readOnlyHint"] is True, "status is not marked read-only")
        body = json.loads(rpc(proc, lines, "tools/call", "readiness", {"name": "secret.status", "arguments": {}})["result"]["content"][0]["text"])
        checks.ok(body == STATUS, "legacy status payload mismatch")
        for name in DISABLED:
            error = rpc(proc, lines, "tools/call", name, {"name": name, "arguments": {}})["error"]
            checks.ok(error["code"] == -32602, "disabled tool was not refused")
        error = rpc(proc, lines, "tools/call", "args", {"name": "secret.status", "arguments": {"unexpected": "x"}})["error"]
        checks.ok(error["code"] == -32602, "status arguments were accepted")
        error = rpc(proc, lines, "initialize", 2, {"protocolVersion": "2025-11-25"})["error"]
        checks.ok(error["code"] == -32600, "second initialize was accepted")
        discovered = rpc(proc, lines, "server/discover", 3)["result"]
        checks.ok(discovered["supportedVersions"] == ["2026-07-28", "2025-11-25"], "discovery versions mismatch")
        checks.ok(discovered["capabilities"] == {"tools": {"listChanged": False}}, "discovery capabilities mismatch")
        checks.ok(discovered["ttlMs"] == 0 and discovered["cacheScope"] == "private", "discovery cache is not private")
        modern = rpc(proc, lines, "tools/list", 4, {"_meta": MODERN})["result"]
        checks.ok([tool["name"] for tool in modern["tools"]] == ["secret.status"], "modern tool list is not status-only")
        called = rpc(proc, lines, "tools/call", 5, {"_meta": MODERN, "name": "secret.status", "arguments": {}})["result"]
        checks.ok(called["resultType"] == "complete" and json.loads(called["content"][0]["text"]) == STATUS, "modern status mismatch")
        error = rpc(proc, lines, "tools/call", 6, {"_meta": MODERN, "name": "secret.submit_result", "arguments": {}})["error"]
        checks.ok(error["code"] == -32602, "modern write tool was not refused")
        proc.stdin.close()
        code = proc.wait(timeout=5)
        checks.ok(code == 0, "mcp status process failed on close")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        shutil.rmtree(spaced.parent, ignore_errors=True)
    return body


def http_status(binary, ui_root, checks, mcp_status):
    proc, lines = spawn(str(binary), ["--local-readiness", str(ui_root)])
    try:
        banner = lines.get(timeout=8)
        if not isinstance(banner, bytes):
            raise AssertionError("http status process produced no banner")
        text = banner.decode("ascii")
        prefix = "SECRET_LOCAL_READY http://127.0.0.1:"
        checks.ok(text.startswith(prefix) and text[len(prefix):].isdigit(), "http banner is not loopback")
        port = int(text[len(prefix):])
        host = "Host: 127.0.0.1:%d" % port
        code, body = http_exchange(port, ["GET /v1/status HTTP/1.1", host])
        checks.ok(code == 200 and json.loads(body) == STATUS, "GET /v1/status mismatch")
        checks.ok(json.loads(body) == mcp_status, "http and mcp status differ")
        code, body = http_exchange(port, ["POST /v1/status HTTP/1.1", host])
        checks.ok(code == 405 and body == b"Read only", "POST /v1/status was not refused")
        code, body = http_exchange(port, ["GET /v1/status HTTP/1.1", "Host: evil.invalid:%d" % port])
        checks.ok(code == 403 and body == b"Refused", "foreign host was not refused")
        code, body = http_exchange(port, ["GET /v1/status HTTP/1.1", host, "Authorization: Bearer synthetic"])
        checks.ok(code == 403 and body == b"Refused", "authorization was not refused")
        code, body = http_exchange(port, ["GET /v1/status HTTP/1.1", host, "Cookie: synthetic=1"])
        checks.ok(code == 403 and body == b"Refused", "cookie was not refused")
        code, body = http_exchange(port, ["GET /v1/status HTTP/1.1", host, "Origin: https://evil.invalid"])
        checks.ok(code == 403 and body == b"Refused", "foreign origin was not refused")
        code, body = http_exchange(port, ["GET /v1/status HTTP/1.1", host, "Origin: http://127.0.0.1:%d" % port])
        checks.ok(code == 200 and json.loads(body) == STATUS, "loopback origin was refused")
        code, body = http_exchange(port, ["GET /v1/assignments HTTP/1.1", host])
        checks.ok(code == 404 and body == b"Not found", "assignment route was exposed")
        code, body = http_exchange(port, ["GET /v1/receipts/synthetic HTTP/1.1", host])
        checks.ok(code == 404 and body == b"Not found", "receipt route was exposed")
        code, body = http_exchange(port, ["GET /../../secret HTTP/1.1", host])
        checks.ok(code == 404 and body == b"Not found", "path traversal was not refused")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pinned_binaries():
    ledger = Path(__file__).with_name("STATUS-PROVENANCE.txt")
    pins = {}
    for line in ledger.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        digest, name = line.split("  ", 1)
        pins[name] = digest
    return pins


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: grok_status_roundtrip.py MCP_BINARY HTTP_BINARY UI_ROOT")
    mcp_binary = Path(sys.argv[1]).resolve()
    http_binary = Path(sys.argv[2]).resolve()
    ui_root = Path(sys.argv[3]).resolve()
    if not mcp_binary.is_file() or not http_binary.is_file() or not (ui_root / "index.html").is_file():
        raise SystemExit("missing existing native binary or ui root")
    pins = pinned_binaries()
    for name, path in (("secret.mcp.main", mcp_binary), ("secret.http.main", http_binary)):
        if file_sha256(path) != pins[name]:
            raise SystemExit("refusing unpinned " + name)
    checks = Check()
    mcp_status = mcp_round_trip(mcp_binary, checks)
    http_status(http_binary, ui_root, checks, mcp_status)
    print("PASS %d local synthetic status checks (spaced mcp config round-trip and native /v1/status; no task authority)" % checks.n)


if __name__ == "__main__":
    main()
