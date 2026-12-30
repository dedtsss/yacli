#!/usr/bin/env python3
"""Узкая проверка существующего MCP BrainVPS, без запросов к Яндексу."""
import argparse
import hashlib
import json
import urllib.error
import urllib.request

ENDPOINT = "http://127.0.0.1:8797"
OLD = frozenset({
    "yacli.disk.info", "yacli.disk.list", "yacli.disk.mkdir", "yacli.disk.read",
    "yacli.disk.upload", "yacli.mail.attachment.export", "yacli.mail.attachment.read_pdf",
    "yacli.mail.folders", "yacli.mail.invite.inspect", "yacli.mail.list", "yacli.mail.read",
    "yacli.mail.search", "yacli.mail.send", "yacli.mail.send_published_link",
})
ADDED = frozenset({"yacli.disk.download", "yacli.disk.download.status"})
NEW = OLD | ADDED
LIVE_BASELINE_OBSERVATION_SHA256 = "cf8648b17500afd3e53381263b3a12763873c2dfffad84864ee48fea971d9324"
LIVE_BASELINE_CONTRACT_SHA256 = "ba1b2a0d0a939a8a7b9b59903540f27f4037f086511e310305f6e0951294ea75"
CAPS = frozenset({"mail.read", "mail.send", "disk.read", "disk.write"})
DENIED_ACCOUNT = "__yacli_brain_acceptance_invalid_account__"
# Эти вызовы не должны доходить до провайдера даже при ошибочном открытии
# инструмента: недопустимая учётная запись и путь проверяются до тела команды.
FORBIDDEN = (
    "yacli.disk.publish", "yacli.disk.unpublish", "yacli.disk.trash.move",
    "yacli.disk.copy", "yacli.disk.move", "yacli.disk.trash.restore",
    "yacli.disk.permissions", "yacli.disk.trash.list",
    "yacli.mail.forward", "yacli.mail.reply", "yacli.mail.eml.export",
    "yacli.mail.folder.delete", "yacli.mail.folder.create",
    "yacli.mail.rules.run", "yacli.contacts.list",
)

class GateError(RuntimeError):
    """Только фиксированный диагностический код, не тело ответа сервиса."""

def require(condition, code):
    if not condition:
        raise GateError(code)

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")

def catalog_map(tools):
    require(isinstance(tools, list), "CATALOG_NOT_LIST")
    result = {}
    for tool in tools:
        require(isinstance(tool, dict) and isinstance(tool.get("name"), str),
                "CATALOG_INVALID_TOOL")
        name = tool["name"]
        require(name not in result, "CATALOG_DUPLICATE")
        result[name] = tool
    return result

def old_fingerprint(catalog):
    return hashlib.sha256(canonical([catalog[name] for name in sorted(OLD)])).hexdigest()

def baseline_observation(tools):
    # Точная сериализация первичного наблюдения: старые определения в живом порядке,
    # json.dumps defaults (ensure_ascii=True, separators с пробелами), только сортировка ключей.
    old = [tool for tool in tools if tool["name"] in OLD]
    return hashlib.sha256(json.dumps(old, sort_keys=True).encode()).hexdigest()


def validate_catalog(tools, candidate=False, baseline=None, observation=None):
    catalog = catalog_map(tools)
    expected = NEW if candidate else OLD
    require(set(catalog) == expected, "CATALOG_ADDED_REMOVED_OR_UNKNOWN")
    if observation is not None:
        require(baseline_observation(tools) == observation, "PINNED_LIVE_CATALOG_CHANGED")
    mail = catalog["yacli.mail.attachment.export"].get("inputSchema", {})
    require(set(mail.get("required", [])) == {"uid", "output_name"}
            and "output_name" in mail.get("properties", {})
            and "output_path" not in mail.get("properties", {}), "OLD_MAIL_SCHEMA_CHANGED")
    for name in ("yacli.mail.attachment.read_pdf", "yacli.mail.invite.inspect"):
        require(catalog[name].get("annotations", {}).get("readOnlyHint") is True,
                "OLD_MAIL_READ_HINT_CHANGED")
    if baseline is not None:
        require(old_fingerprint(catalog) == baseline, "OLD_CATALOG_SCHEMA_CHANGED")
    if candidate:
        download = catalog["yacli.disk.download"]
        status = catalog["yacli.disk.download.status"]
        p = download.get("inputSchema", {}).get("properties", {})
        require(set(p) >= {"path", "output_path", "expected_revision", "expected_size",
                           "expected_md5", "review_sha256", "dry_run", "force"}
                and p["force"].get("enum") == [False]
                and download.get("annotations", {}).get("readOnlyHint") is False,
                "EXPORT_CONTRACT_CHANGED")
        schema = status.get("inputSchema", {})
        require(set(schema.get("required", [])) ==
                {"path", "output_path", "expected_revision", "expected_size", "expected_md5"}
                and status.get("annotations", {}).get("readOnlyHint") is True,
                "STATUS_CONTRACT_CHANGED")
    return catalog, old_fingerprint(catalog)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

class Mcp:
    """Только фиксированный loopback; без proxy, redirect, вывода ответов или секретов."""
    def __init__(self, bearer=None):
        self.bearer = bearer
        self.session = None
        self.seq = 0
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def rpc(self, method, params):
        self.seq += 1
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if self.bearer:
            headers["Authorization"] = "Bearer " + self.bearer
        payload = canonical({"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params})
        try:
            with self.opener.open(urllib.request.Request(ENDPOINT + "/mcp", payload, headers), timeout=8) as r:
                require(r.status == 200, "MCP_HTTP_STATUS")
                self.session = r.headers.get("Mcp-Session-Id", self.session)
                raw = r.read(2_000_001)
                require(len(raw) <= 2_000_000, "MCP_REPLY_LIMIT")
            obj = json.loads(raw)
        except urllib.error.HTTPError as error:
            if error.code in (401, 403):
                raise GateError("MCP_AUTH_REQUIRED") from None
            raise GateError("MCP_HTTP_FAILURE") from None
        except (OSError, ValueError):
            raise GateError("MCP_IO_FAILURE") from None
        require(isinstance(obj, dict) and obj.get("id") == self.seq, "MCP_REPLY_ID")
        return obj

    def initialize(self):
        obj = self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                      "clientInfo": {"name": "brain-readonly-acceptance", "version": "1"}})
        require("result" in obj and bool(self.session), "MCP_INITIALIZE_FAILED")

    def tools(self):
        reply = self.rpc("tools/list", {})
        require("result" in reply, "MCP_CATALOG_FAILED")
        return reply["result"].get("tools")


def authenticate(bearer=None):
    unauth = Mcp()
    try:
        unauth.initialize()
    except GateError as error:
        require(str(error) == "MCP_AUTH_REQUIRED" and bearer, "AUTH_BASELINE_UNAVAILABLE")
        auth = Mcp(bearer)
        auth.initialize()
        return auth, "bearer"
    require(not bearer, "AUTH_EXPECTED_BEARER_BUT_OPEN")
    return unauth, "trusted-loopback"


def require_denied(reply, expected):
    err = reply.get("error")
    # Не сохранять и не печатать текст, поскольку неизвестный сервер мог ответить данными.
    require(isinstance(err, dict) and expected in str(err.get("message", "")).lower(),
            "ACL_NEGATIVE_PROBE_NOT_CONFIRMED")


def negative_probes(mcp, candidate=False, allowed_disk_root=None):
    for name in FORBIDDEN:
        reply = mcp.rpc("tools/call", {"name": name, "arguments": {
            "account": DENIED_ACCOUNT, "path": "disk:/../__never_execute__", "dry_run": True,
        }})
        require_denied(reply, "capability denied")
    for account in (DENIED_ACCOUNT, 123):
        reply = mcp.rpc("tools/call", {"name": "yacli.mail.folders", "arguments": {"account": account}})
        require_denied(reply, "account")
    reply = mcp.rpc("tools/call", {"name": "yacli.disk.list", "arguments": {
        "path": "disk:/../__never_execute__",
    }})
    require_denied(reply, "unsafe")
    count = len(FORBIDDEN) + 3
    if candidate:
        # Каждый запрос заведомо запрещён до провайдера: account ACL, remote traversal
        # либо назначение вне отдельно разрешённого локального корня.
        for name in sorted(ADDED):
            args = {
                "path": "disk:/../__never_execute__",
                "output_path": "/__yacli_acceptance_must_not_create__",
                "expected_revision": 1, "expected_size": 1, "expected_md5": "0"*32,
            }
            if name == "yacli.disk.download":
                args["dry_run"] = True
            for change, message in (
                    ({"account": DENIED_ACCOUNT}, "account"),
                    ({}, "unsafe"),
                    ({"path": allowed_disk_root}, "вне разрешенных")):
                # Для проверки выхода за local root remote path должен быть
                # разрешённым. Если CLI не получил его, не изображать проверку.
                if message == "вне разрешенных" and allowed_disk_root is None:
                    continue
                reply = mcp.rpc("tools/call", {"name": name, "arguments": dict(args, **change)})
                require_denied(reply, message)
                count += 1
    return count


def accept(candidate=False, baseline=None, bearer=None, allowed_disk_root=None):
    mcp, auth_mode = authenticate(bearer)
    tools = mcp.tools()
    catalog, fingerprint = validate_catalog(tools, candidate,
                                             LIVE_BASELINE_CONTRACT_SHA256,
                                             LIVE_BASELINE_OBSERVATION_SHA256)
    require(baseline is None or baseline == LIVE_BASELINE_CONTRACT_SHA256,
            "LIVE_BASELINE_CONTRACT_NOT_PINNED")
    # Prove the supposedly invalid account before calling *any* tool. Exact
    # dynamic account enumeration comes from the pinned live catalog, no actual
    # account IDs or values printed/returned.
    account = catalog["yacli.mail.folders"].get("inputSchema", {}).get("properties", {}).get("account", {})
    allowed = account.get("enum")
    require(isinstance(allowed, list) and allowed
            and all(isinstance(value, str) for value in allowed)
            and account.get("default") in allowed and DENIED_ACCOUNT not in allowed,
            "DENIED_ACCOUNT_NOT_PROVEN")
    denies = negative_probes(mcp, candidate, allowed_disk_root)
    return {"state": "PASS", "phase": "candidate" if candidate else "baseline",
            "auth_mode": auth_mode, "tools": sorted(catalog), "old_contract_sha256": fingerprint,
            "live_baseline_observation_sha256": baseline_observation(tools),
            "denied_probes": denies, "export_output_denial_verified": bool(candidate and allowed_disk_root),
            "scope": "loopback_catalog_no_provider_requests"}


def supplied_bearer(fd):
    if fd is None:
        return None
    require(fd >= 3, "INVALID_BEARER_FD")
    import os
    chunks = bytearray()
    while len(chunks) <= 8192:
        block = os.read(fd, 8193-len(chunks))
        if not block:
            break
        chunks.extend(block)
    value = bytes(chunks)
    require(0 < len(value) <= 8192, "INVALID_BEARER_LENGTH")
    try:
        token = value.decode("ascii").rstrip("\r\n")
    except UnicodeError:
        raise GateError("INVALID_BEARER_VALUE") from None
    require(bool(token) and all(33 <= ord(c) <= 126 for c in token), "INVALID_BEARER_VALUE")
    return token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("baseline", "candidate"), required=True)
    parser.add_argument("--old-contract-sha256")
    parser.add_argument("--bearer-fd", type=int)
    args = parser.parse_args()
    try:
        require(args.phase == "baseline" or args.old_contract_sha256, "BASELINE_FINGERPRINT_REQUIRED")
        result = accept(args.phase == "candidate", args.old_contract_sha256,
                        supplied_bearer(args.bearer_fd))
    except GateError as error:
        print(json.dumps({"state": "BLOCKED", "code": str(error)}))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
