"""Локальная проверка DevCat через настоящий MCP (без аккаунтов и сети провайдера)."""
import base64
import fcntl
import hashlib
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
import socket
import shlex
import threading
import unittest

BINARY = os.environ.get("YACLI_TEST_BINARY", "target/debug/yacli")
MIB = 1024 * 1024
UNIT = bytes(range(256)) * 256
REMOTE = "disk:/fixture/source"
NAME = "yacli.disk.download"


def digest(kind, size):
    h = hashlib.new(kind)
    for pos in range(0, size, len(UNIT)):
        h.update(UNIT[:min(size - pos, len(UNIT))])
    return h.hexdigest()


class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        src = self.server
        path = self.path.split("?")[0]
        if path == "/v1/disk" or path.startswith("/v1/disk/"):
            if self.headers.get("Authorization") != "OAuth synthetic":
                self.send_error(403)
                return
            src.metadata_requests.append(path)
            if (src.scenario == "slow_metadata" and path.endswith("/resources")
                or src.scenario == "slow_ticket" and path.endswith("/download")
                or src.scenario == "slow_final_metadata" and path.endswith("/resources") and src.offsets
                or src.scenario == "slow_final_uid" and path == "/v1/disk" and src.offsets):
                time.sleep(2)
            if src.scenario == "cumulative_metadata":
                time.sleep(.65)
            if path == "/v1/disk":
                obj = {"total_space": 1000000000, "used_space": 1, "user": {"uid": src.uid}}
            elif path.endswith("/download"):
                obj = {"href": (src.ticket_url or src.url + "/data?key=private-ticket"), "method": "GET"}
            else:
                obj = {"path": REMOTE, "name": "source", "type": "file", "size": src.size,
                       "md5": src.md5, "revision": src.revision, "public_key": "private-key"}
            body = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                if src.scenario == "slow_ticket_body" and path.endswith("/download"):
                    self.wfile.write(body[:1])
                    self.wfile.flush()
                    time.sleep(2)
                    self.wfile.write(body[1:])
                else:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if path == "/redirect":
            self.send_response(302)
            self.send_header("Location", src.redirect_url)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path != "/data" or self.headers.get("Authorization") or self.headers.get("Referer"):
            self.send_error(403)
            return
        offset = int(self.headers.get("Range", "bytes=0-")[6:-1])
        src.offsets.append(offset)
        status = 200 if offset == 0 else 206
        if src.scenario == "ignored":
            status = 200
        if src.scenario == "416":
            status = 416
        self.send_response(status)
        total = src.size
        count = total - offset
        if status == 206:
            start = offset + (1 if src.scenario == "bad_range" else 0)
            if src.scenario != "missing_range":
                actual_total = total + (1 if src.scenario == "bad_total" else 0)
                self.send_header("Content-Range", f"bytes {start}-{total-1}/{actual_total}")
                if src.scenario == "duplicate_range":
                    self.send_header("Content-Range", "bytes 0-0/1")
        self.send_header("Content-Length", str(count + (1 if src.scenario == "bad_length" else 0)))
        self.end_headers()
        if src.scenario == "interrupt":
            count //= 2
        if src.scenario == "racing_destination":
            src.destination.write_bytes(b"already present")
        if src.scenario == "rename_parent":
            src.destination.parent.rename(src.destination.parent.with_name("moved"))
            src.destination.parent.mkdir(mode=0o700)
        if src.scenario == "stall":
            time.sleep(2)
        if src.scenario == "change_uid":
            src.uid = "2001"
        if src.scenario == "change":
            src.revision += 1
        try:
            while count > 0:
                n = min(count, len(UNIT))
                self.wfile.write(UNIT[:n])
                count -= n
        except (BrokenPipeError, ConnectionResetError):
            pass


class Export(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.mail_root = self.base / "attachments"
        self.mail_root.mkdir(mode=0o700)
        self.download_root = self.base / "out"
        self.download_root.mkdir(mode=0o700)
        self.root = self.download_root / "disk-export"
        self.root.mkdir(mode=0o700)
        self.out = self.root / "file.bin"
        self.s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.s.url = "http://127.0.0.1:" + str(self.s.server_port)
        threading.Thread(target=self.s.serve_forever, daemon=True).start()
        self.addCleanup(self.s.server_close)
        self.addCleanup(self.s.shutdown)
        self.s.scenario = ""
        self.s.destination = self.out
        self.s.offsets = []
        self.s.metadata_requests = []
        self.s.revision = 100
        self.s.uid = "2000"
        self.s.ticket_url = None
        self.s.redirect_url = None
        self.set_size(2 * MIB)
        (self.base / "accounts.toml").write_text(f"""
version = 1
[accounts.fixture]
email = "unit@example.test"
default = true
[accounts.fixture.mail]
enabled = false
auth_mode = "app_password"
imap_host = "127.0.0.1"
imap_port = 993
smtp_host = "127.0.0.1"
smtp_port = 465
[accounts.fixture.calendar]
enabled = false
auth_mode = "app_password"
caldav_base_url = "http://127.0.0.1"
[accounts.fixture.disk]
enabled = true
auth_mode = "oauth"
rest_base_url = "{self.s.url}"
credential_ref = "env:YACLI_FIXTURE_TOKEN"
""")

    def set_size(self, size):
        self.s.size = size
        self.s.md5 = digest("md5", size)

    def start(self, **extra):
        env = dict(PATH=os.environ["PATH"], HOME=str(self.base), YACLI_CONFIG_DIR=str(self.base),
                   YACLI_DEVCAT_ACCOUNT="fixture", YACLI_DEVCAT_MODE="1",
                   YACLI_DEVCAT_OAUTH_CLIENT_ID="fixture", YACLI_DEVCAT_CAPABILITIES="disk.read",
                   YACLI_DEVCAT_DISK_ROOTS="disk:/fixture", YACLI_FIXTURE_TOKEN="synthetic",
                   YACLI_DEVCAT_DISK_EXPORT_ROOT=str(self.root),
                   YACLI_DEVCAT_ATTACHMENT_ROOT=str(self.mail_root), NO_PROXY="*",
                   YACLI_DEVCAT_EXPORT_SYNTHETIC="1")
        env.update(extra)
        self.proc = subprocess.Popen([BINARY, "mcp"], env=env, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(self.close, self.proc)
        self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                "clientInfo": {"name": "unit", "version": "1"}})

    @staticmethod
    def close(p):
        p.stdin.close()
        p.wait(timeout=10)
        p.stdout.close()

    def rpc(self, method, params):
        p = self.proc
        p.stdin.write(json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)) + "\n")
        p.stdin.flush()
        return json.loads(p.stdout.readline())

    def call(self, succeed=True, **extra):
        args = {"path": REMOTE, "output_path": str(self.out), **extra}
        res = self.rpc("tools/call", {"name": NAME, "arguments": args})
        self.assertNotIn("private-ticket", str(res))
        self.assertNotIn("private-key", str(res))
        result = res.get("result", {})
        self.assertEqual(not res.get("error") and not result.get("isError"), succeed, res)
        return result.get("structuredContent", {})

    def review(self, **extra):
        return self.call(dry_run=True, **extra)["review_sha256"]

    def download(self, success=True, **extra):
        return self.call(success, review_sha256=self.review(**extra), **extra)

    def status(self, state, **extra):
        r = self.rpc("tools/call", {"name": NAME + ".status", "arguments": {
            "path": REMOTE, "output_path": str(self.out),
            "expected_md5": self.s.md5, "expected_size": self.s.size,
            "expected_revision": self.s.revision, **extra}})
        self.assertEqual(r.get("result", {}).get("structuredContent", {}).get("status"), state, r)
        return r["result"]["structuredContent"]

    def another_provider(self):
        second = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        second.url = "http://127.0.0.1:" + str(second.server_port)
        for k in ("destination","scenario","uid","md5","revision","size","ticket_url","redirect_url"):
            setattr(second,k,getattr(self.s,k))
        second.offsets = []
        second.metadata_requests = []
        threading.Thread(target=second.serve_forever, daemon=True).start()
        self.addCleanup(second.server_close)
        self.addCleanup(second.shutdown)
        return second

    def test_api_origin_binding(self):
        self.start()
        first = self.review()
        second = self.another_provider()
        conf = self.base / "accounts.toml"
        conf.write_text(conf.read_text().replace(self.s.url,second.url))
        self.call(False, review_sha256=first)
        self.assertEqual(second.offsets, [])
        self.call(True, review_sha256=self.review())
        self.assertEqual(second.offsets, [0])

    def test_consumed_review_cannot_revive(self):
        self.start()
        self.s.scenario = "interrupt"
        first = self.review()
        self.call(False, review_sha256=first)
        self.s.scenario = ""
        second = self.review()
        self.assertNotEqual(first,second)
        self.call(False,review_sha256=first)
        self.assertEqual(self.s.offsets,[0])
        self.call(True,review_sha256=second)

    def test_uid_change_mid_stream(self):
        self.start()
        self.s.scenario = "change_uid"
        self.download(False)
        self.assertFalse(self.out.exists())

    def test_unprotected_ancestor(self):
        self.start()
        self.download_root.chmod(0o777)
        self.call(False,dry_run=True)
        self.assertEqual(self.s.offsets,[])

    def test_atomic_marker_recovery(self):
        self.start()
        state = self.root / ".yacli-export-state"
        state.mkdir(mode=0o700)
        orphan = state / "tmp-0123"
        orphan.write_bytes(b"partial metadata record")
        orphan.chmod(0o600)
        self.download()
        self.assertEqual(orphan.read_bytes(),b"partial metadata record")
        self.status("ready")

    def test_uid_binding_and_review_freshness(self):
        self.start()
        first = self.review()
        self.s.uid = "2001"
        self.call(False, review_sha256=first)
        self.assertEqual(self.s.offsets, [])
        self.s.uid = "2000"
        second = self.review()
        self.assertNotEqual(first, second)
        self.call(False, review_sha256=first)
        self.call(True, review_sha256=second)
        self.assertFalse("2000" in str(self.status("ready")))
        self.call(False, review_sha256=second)

    def test_redirect_origin(self):
        self.start()
        self.s.ticket_url = self.s.url + "/redirect?key=private-ticket"
        self.s.redirect_url = self.s.url + "/data"
        self.download()
        self.out = self.root / "denied"
        second = self.another_provider()
        self.s.redirect_url = second.url + "/data"
        self.download(False)
        self.assertFalse(self.out.exists())
        self.assertEqual(second.offsets, [])
        self.s.ticket_url = second.url + "/data"
        self.download(False)
        self.assertEqual(second.offsets, [])

    def test_origin_requires_explicit_synthetic(self):
        self.start(YACLI_DEVCAT_EXPORT_SYNTHETIC="0")
        self.call(False, dry_run=True)
        self.assertEqual(self.s.offsets, [])

    def test_parent_rename(self):
        self.start()
        self.out = self.root / "nest" / "data.bin"
        self.out.parent.mkdir(mode=0o700)
        self.s.destination = self.out
        self.s.scenario = "rename_parent"
        self.download(False)
        self.assertFalse(self.out.exists())
        self.assertFalse((self.root / "moved" / "data.bin").exists())

    def test_status(self):
        self.start()
        self.status("unknown")
        self.s.scenario = "interrupt"
        self.download(False)
        self.status("partial")
        self.s.scenario = ""
        expected = self.download()["download"]["sha256"]
        self.assertEqual(self.status("ready")["sha256"], expected)
        self.out.write_bytes(b"tamper")
        self.status("unknown")

    def assert_lock_free(self):
        fd = os.open(self.root, os.O_DIRECTORY)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)

    def test_service_ticket_deadline(self):
        self.start(YACLI_DEVCAT_EXPORT_TOTAL_SECS="1")
        for scenario in ("slow_ticket", "slow_ticket_body"):
            self.s.scenario = ""
            token = self.review()
            self.s.scenario = scenario
            start = time.monotonic()
            self.call(False, review_sha256=token)
            self.assertLess(time.monotonic() - start, 1.8)
            self.assertEqual(self.s.offsets,[])
            self.assertFalse(self.out.exists())
            self.assert_lock_free()

    def test_service_metadata_deadline(self):
        self.start(YACLI_DEVCAT_EXPORT_TOTAL_SECS="1")
        for scenario in ("slow_metadata","cumulative_metadata"):
            self.s.scenario = scenario
            start = time.monotonic()
            self.call(False,dry_run=True)
            self.assertLess(time.monotonic() - start,1.8)
            self.assertEqual(self.s.offsets,[])
            self.assertFalse(self.out.exists())
            self.assert_lock_free()

    def test_service_final_identity_deadline(self):
        self.start(YACLI_DEVCAT_EXPORT_TOTAL_SECS="1")
        for scenario in ("slow_final_metadata","slow_final_uid"):
            self.out = self.root / scenario
            self.s.offsets = []
            self.s.scenario = ""
            token = self.review()
            self.s.scenario = scenario
            start = time.monotonic()
            self.call(False,review_sha256=token)
            self.assertLess(time.monotonic() - start,1.8)
            self.assertEqual(self.s.offsets,[0])
            self.assertFalse(self.out.exists())
            self.assert_lock_free()

    def inspect_vault_helper(self, helper, marker):
        root = shlex.quote(str(self.root))
        marker = shlex.quote(str(marker))
        helper.write_text(
            "#!/bin/sh\n"
            f"root={root}\n"
            "for fd in /proc/$$/fd/*; do\n"
            "  path=$(readlink \"$fd\" 2>/dev/null) || continue\n"
            f'  case "$path" in "$root"|"$root"/*) printf "%s\\n" "$path" >> {marker};; esac\n'
            "done\n"
            'case "$2" in FIXTURE_BEARER) printf synthetic-bearer;; FIXTURE_DISK) printf synthetic;; *) exit 1;; esac\n')
        helper.chmod(0o700)

    def test_export_fds_not_inherited_by_vault_helper(self):
        helper = self.base / "inspect-helper"
        marker = self.base / "inherited-export-fd"
        self.inspect_vault_helper(helper, marker)
        conf = self.base / "accounts.toml"
        conf.write_text(conf.read_text().replace("env:YACLI_FIXTURE_TOKEN","vault:FIXTURE_DISK"))
        self.start(YACLI_DEVCAT_VAULT_HELPER=str(helper))
        self.review()
        self.assertFalse(marker.exists(), marker.read_text() if marker.exists() else "")
        self.assertEqual(self.s.offsets,[])
        self.assert_lock_free()

    def test_vault_deadline(self):
        helper = self.base / "slow-helper"
        helper.write_text("#!/bin/sh\nsleep 2\nprintf synthetic\n")
        helper.chmod(0o700)
        conf = self.base / "accounts.toml"
        conf.write_text(conf.read_text().replace("env:YACLI_FIXTURE_TOKEN","vault:FIXTURE_SLOW"))
        self.start(YACLI_DEVCAT_VAULT_HELPER=str(helper),YACLI_DEVCAT_EXPORT_TOTAL_SECS="1")
        for _ in range(4):
            start = time.monotonic()
            self.call(False,dry_run=True)
            self.assertLess(time.monotonic()-start,1.8)
            self.assertEqual(self.s.metadata_requests,[])
            self.assert_lock_free()

    def test_disabled_disk_never_reads_secret_or_provider(self):
        helper = self.base / "disabled-helper"
        marker = self.base / "secret-queried"
        helper.write_text(f"#!/bin/sh\ntouch '{marker}'\nprintf synthetic\n")
        helper.chmod(0o700)
        conf = self.base / "accounts.toml"
        conf.write_text(conf.read_text().replace("enabled = true","enabled = false")
                        .replace("env:YACLI_FIXTURE_TOKEN","vault:FIXTURE_DISABLED"))
        self.start(YACLI_DEVCAT_VAULT_HELPER=str(helper))
        self.call(False,dry_run=True)
        args={"path":REMOTE,"output_path":str(self.out),"expected_md5":self.s.md5,
              "expected_size":self.s.size,"expected_revision":self.s.revision}
        r=self.rpc("tools/call",{"name":NAME+".status","arguments":args})
        self.assertTrue(r.get("error") or r["result"].get("isError"))
        self.assertFalse(marker.exists())
        self.assertEqual(self.s.metadata_requests,[])

    def test_orphan_receipt_refuses_before_body(self):
        self.start()
        self.download()
        self.out.unlink()
        self.status("unknown")
        self.call(False,dry_run=True)
        self.assertEqual(self.s.offsets,[0])
        self.assertFalse(self.out.exists())

    def test_receipt_mismatched_part_refuses_before_body(self):
        self.start()
        self.s.scenario = "racing_destination"
        self.download(False)
        self.out.unlink()
        part, = (self.root / ".yacli-export-state").glob("*.part")
        part.rename(part.with_suffix(".old"))
        part.write_bytes(b"other")
        part.chmod(0o600)
        self.call(False,dry_run=True)
        self.assertEqual(self.s.offsets,[0])

    def test_old_revision_status_is_unknown(self):
        self.start()
        self.download()
        self.s.revision += 1
        self.status("unknown",expected_revision=self.s.revision-1)
        self.assertEqual(self.s.offsets,[0])
        self.assertTrue(self.out.exists())

    def test_total_deadline(self):
        self.start(YACLI_DEVCAT_EXPORT_TOTAL_SECS="1")
        self.s.scenario = "stall"
        start = time.monotonic()
        self.download(False)
        self.assertLess(time.monotonic() - start, 1.8)
        self.assertFalse(self.out.exists())

    def test_idle_deadline(self):
        self.start(YACLI_DEVCAT_EXPORT_IDLE_SECS="1")
        self.s.scenario = "stall"
        start = time.monotonic()
        self.download(False)
        self.assertLess(time.monotonic() - start, 1.8)
        self.assertFalse(self.out.exists())

    def test_mail_cannot_write_into_export_root(self):
        self.start(YACLI_DEVCAT_CAPABILITIES="disk.read,mail.read")
        r = self.rpc("tools/call", {"name":"yacli.mail.attachment.export", "arguments":{
            "uid":1, "output_name":str(self.out), "index":1}})
        self.assertIn("только имя файла", str(r))
        self.call(False, dry_run=True, output_path=str(self.download_root / "mail.bin"))

    def test_http_auth_catalog_and_subject(self):
        helper = self.base / "vault-fixture"
        marker = self.base / "http-inherited-export-fd"
        self.inspect_vault_helper(helper, marker)
        conf = self.base / "accounts.toml"
        conf.write_text(conf.read_text().replace("env:YACLI_FIXTURE_TOKEN","vault:FIXTURE_DISK"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port = sock.getsockname()[1]
        env = dict(PATH=os.environ["PATH"], HOME=str(self.base), YACLI_CONFIG_DIR=str(self.base),
                   YACLI_DEVCAT_ACCOUNT="fixture", YACLI_DEVCAT_MODE="1",
                   YACLI_DEVCAT_OAUTH_CLIENT_ID="fixture",
                   YACLI_DEVCAT_CAPABILITIES="disk.read,disk.write,mail.read,mail.send",
                   YACLI_DEVCAT_DISK_ROOTS="disk:/fixture", YACLI_FIXTURE_TOKEN="synthetic",
                   YACLI_DEVCAT_DISK_EXPORT_ROOT=str(self.root),
                   YACLI_DEVCAT_ATTACHMENT_ROOT=str(self.mail_root), NO_PROXY="*",
                   YACLI_DEVCAT_EXPORT_SYNTHETIC="1",
                   YACLI_DEVCAT_MCP_TOKEN_VAULT_KEY="FIXTURE_BEARER",
                   YACLI_DEVCAT_VAULT_HELPER=str(helper))
        proc = subprocess.Popen([BINARY, "mcp", "--transport","http","--listen",f"127.0.0.1:{port}"],
                                env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def stop():
            proc.terminate()
            proc.wait(timeout=10)
        self.addCleanup(stop)
        origin = f"http://127.0.0.1:{port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(origin + "/healthz",timeout=.1).close()
                break
            except OSError:
                time.sleep(.02)
        def request(method, params, session=None, auth=True):
            headers = {"Content-Type":"application/json","Accept":"application/json, text/event-stream"}
            if auth:
                headers["Authorization"]="Bearer synthetic-bearer"
            if session:
                headers["Mcp-Session-Id"]=session
            req = urllib.request.Request(origin + "/mcp", headers=headers, data=json.dumps({
                "jsonrpc":"2.0","id":1,"method":method,"params":params}).encode())
            with urllib.request.urlopen(req,timeout=10) as res:
                return json.load(res),res.headers.get("Mcp-Session-Id")
        init = {"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}
        with self.assertRaises(urllib.error.HTTPError) as err:
            request("initialize",init,auth=False)
        self.assertIn(err.exception.code,(401,403))
        _,a = request("initialize",init)
        _,b = request("initialize",init)
        listed,_ = request("tools/list",{},a)
        by_name = {v["name"]:v for v in listed["result"]["tools"]}
        self.assertIn(NAME,by_name)
        self.assertIn(NAME+".status",by_name)
        self.assertIn("expected_md5",by_name[NAME]["inputSchema"]["properties"])
        # Both new methods must reject denied account/remote path/output before
        # any token helper or provider transfer. Actual HTTP, synthetic credentials.
        before_metadata = list(self.s.metadata_requests)
        for name in (NAME, NAME + ".status"):
            required = {"path": REMOTE, "output_path": str(self.out),
                        "expected_revision": self.s.revision, "expected_size": self.s.size,
                        "expected_md5": self.s.md5}
            if name == NAME:
                required["dry_run"] = True
            for change in ({"account": "__denied__"},
                           {"path": "disk:/../__never_execute__"},
                           {"output_path": str(self.download_root / "outside.bin")}):
                denied, _ = request("tools/call", {"name": name,
                    "arguments": dict(required, **change)}, a)
                self.assertIn("error", denied, denied)
        self.assertEqual(self.s.metadata_requests, before_metadata)
        self.assertEqual(self.s.offsets, [])
        self.assertFalse(self.out.exists())
        # Execute the deployment acceptance implementation, not just analogous
        # manual calls, against this real local HTTP service and fixture catalog.
        import importlib.util
        adapter_path = Path(__file__).resolve().parents[1] / "ops/devcat-yandex/brain/acceptance.py"
        spec = importlib.util.spec_from_file_location("brain_acceptance_fixture", adapter_path)
        acceptance = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(acceptance)
        fixture_tools = listed["result"]["tools"]
        acceptance.ENDPOINT = origin
        acceptance.LIVE_BASELINE_OBSERVATION_SHA256 = acceptance.baseline_observation(fixture_tools)
        acceptance.LIVE_BASELINE_CONTRACT_SHA256 = acceptance.old_fingerprint(
            acceptance.catalog_map(fixture_tools))
        accepted = acceptance.accept(True, acceptance.LIVE_BASELINE_CONTRACT_SHA256,
                                     "synthetic-bearer", "disk:/fixture")
        self.assertTrue(accepted["export_output_denial_verified"], accepted)
        self.assertEqual(accepted["denied_probes"], len(acceptance.FORBIDDEN) + 3 + 6)
        self.assertEqual(self.s.metadata_requests, before_metadata)
        self.assertEqual(self.s.offsets, [])
        self.assertFalse(self.out.exists())
        args = {"path":REMOTE,"output_path":str(self.out)}
        prev,_ = request("tools/call",{"name":NAME,"arguments":dict(args,dry_run=True)},a)
        token = prev["result"]["structuredContent"]["review_sha256"]
        call = {"name":NAME,"arguments":dict(args,review_sha256=token)}
        wrong,_ = request("tools/call",call,b)
        self.assertTrue(wrong.get("error") or wrong.get("result",{}).get("isError"))
        self.assertFalse(self.out.exists())
        right,_ = request("tools/call",call,a)
        self.assertEqual(right["result"]["structuredContent"]["download"]["sha256"],digest("sha256",self.s.size))
        review2 = dict(args,output_path=str(self.root/"active"),dry_run=True)
        p2,_ = request("tools/call",{"name":NAME,"arguments":review2},a)
        token2 = p2["result"]["structuredContent"]["review_sha256"]
        self.s.scenario = "stall"
        review2.update(dry_run=False,review_sha256=token2)
        worker = threading.Thread(target=lambda: request("tools/call",{"name":NAME,"arguments":review2},a))
        worker.start()
        for _ in range(100):
            if len(self.s.offsets) >= 2:
                break
            time.sleep(.01)
        status,_ = request("tools/call",{"name":NAME+".status","arguments":{
            "path":REMOTE,"output_path":review2["output_path"],"expected_revision":self.s.revision,
            "expected_md5":self.s.md5,"expected_size":self.s.size}},a)
        worker.join(timeout=10)
        self.assertEqual(status["result"]["structuredContent"]["status"],"in_progress",status)
        self.assertFalse(marker.exists(), marker.read_text() if marker.exists() else "")
        self.assert_lock_free()

    def test_exact_legacy_catalog_plus_export(self):
        self.start(YACLI_DEVCAT_CAPABILITIES="mail.read,mail.send,disk.read,disk.write")
        response = self.rpc("tools/list", {})
        tools = response["result"]["tools"]
        by_name = {v["name"]:v for v in tools}
        expected = {
            "yacli.disk.info", "yacli.disk.list", "yacli.disk.mkdir", "yacli.disk.read",
            "yacli.disk.upload", "yacli.disk.download", "yacli.disk.download.status",
            "yacli.mail.attachment.export", "yacli.mail.attachment.read_pdf",
            "yacli.mail.folders", "yacli.mail.invite.inspect", "yacli.mail.list",
            "yacli.mail.read", "yacli.mail.search", "yacli.mail.send",
            "yacli.mail.send_published_link",
        }
        self.assertEqual(len(tools),len(expected))
        self.assertEqual(set(by_name),expected)
        mail_schema=by_name["yacli.mail.attachment.export"]["inputSchema"]
        self.assertEqual(mail_schema["required"],["uid","output_name"])
        self.assertNotIn("output_path",mail_schema["properties"])
        for name in ("yacli.mail.attachment.read_pdf","yacli.mail.invite.inspect"):
            self.assertTrue(by_name[name]["annotations"]["readOnlyHint"])
            result=self.rpc("tools/call",{"name":name,"arguments":{"uid":1}})
            self.assertTrue(result.get("error") or result.get("result",{}).get("isError"))
        self.assertEqual(self.s.metadata_requests,[])

    def test_old_download_roots_are_not_export_authority(self):
        self.start(YACLI_DEVCAT_DISK_EXPORT_ROOT="", YACLI_DEVCAT_DOWNLOAD_ROOTS=str(self.download_root))
        self.call(False, dry_run=True)
        self.assertEqual(self.s.metadata_requests, [])

    def test_overlapping_legacy_roots_refused(self):
        self.start(YACLI_DEVCAT_ATTACHMENT_ROOT=str(self.download_root))
        self.call(False, dry_run=True)
        self.assertEqual(self.s.metadata_requests,[])
        self.start(YACLI_DEVCAT_UPLOAD_ROOTS=str(self.download_root))
        self.call(False, dry_run=True)
        self.assertEqual(self.s.metadata_requests,[])

    def test_sizes(self):
        self.start()
        for size in (2*MIB, 64*MIB):
            self.set_size(size)
            self.out = self.root / str(size)
            r = self.download()["download"]
            self.assertEqual(r["sha256"], digest("sha256", size))
            self.assertEqual(r["bytes_written"], size)
            with self.out.open("rb") as f:
                self.assertEqual(hashlib.file_digest(f, "sha256").hexdigest(), r["sha256"])
            self.assertEqual(self.out.stat().st_mode & 0o777, 0o600)
            self.assertLess(len(json.dumps(r)), 2048)

    def test_preview_identity_and_acl(self):
        self.start()
        for changes in (dict(expected_revision=99), dict(expected_md5="f"*32),
                        dict(expected_size=1), dict(expected_size="x"), dict(force=True),
                        dict(account="no"), dict(path="disk:/elsewhere/not-allowed"),
                        dict(output_path=str(self.root / ".." / "outside"))):
            self.call(False, dry_run=True, **changes)
        token = self.review()
        self.s.revision += 1
        self.call(False, review_sha256=token)
        self.assertEqual(self.s.offsets, [])
        self.assertFalse(self.out.exists())

    def test_integrity(self):
        self.start()
        for scenario in ("bad_length", "change", "bad_md5"):
            self.s.scenario = scenario
            if scenario == "bad_md5":
                self.s.md5 = "f"*32
            self.download(False)
            self.assertFalse(self.out.exists())

    def test_resume(self):
        self.start()
        self.s.scenario = "interrupt"
        self.download(False)
        self.assertFalse(self.out.exists())
        for scenario in ("bad_range", "bad_total", "missing_range", "duplicate_range", "416", "ignored"):
            self.s.scenario = scenario
            self.download(False)
            self.assertFalse(self.out.exists())
        self.s.scenario = ""
        self.assertEqual(self.download()["download"]["resumed_from_bytes"], MIB)
        self.assertEqual(self.s.offsets, [0] + [MIB] * 7)

    def test_refuse_existing_and_link(self):
        self.start()
        self.out.write_bytes(b"untouched")
        self.call(False, dry_run=True)
        self.assertEqual(self.out.read_bytes(), b"untouched")
        link = self.root / "link"
        link.symlink_to(self.root, target_is_directory=True)
        self.call(False, dry_run=True, output_path=str(link / "new"))
        self.assertFalse((link / "new").exists())

    def test_racing_destination(self):
        self.start()
        self.s.scenario = "racing_destination"
        self.download(False)
        self.assertEqual(self.out.read_bytes(), b"already present")

    def test_zero_and_complete_staging(self):
        self.start()
        self.set_size(0)
        self.assertEqual(self.download()["download"]["bytes_written"], 0)
        self.out = self.root / "resumed"
        self.s.destination = self.out
        self.set_size(2*MIB)
        self.s.scenario = "racing_destination"
        self.download(False)
        self.out.unlink()
        self.s.scenario = "416"
        old = len(self.s.offsets)
        r = self.download()["download"]
        self.assertEqual(len(self.s.offsets), old)
        self.assertEqual(r["resumed_from_bytes"], self.s.size)
        self.assertEqual(r["sha256"], digest("sha256", self.s.size))

    def test_arguments_must_be_object(self):
        self.start()
        reply = self.rpc("tools/call", {"name": NAME, "arguments": []})
        self.assertTrue(reply.get("error") or reply.get("result", {}).get("isError"))
        self.assertTrue(self.review())

    def test_root_lock(self):
        self.start()
        fd = os.open(self.root, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.call(False, dry_run=True)
            self.assertEqual(self.s.offsets, [])
        finally:
            os.close(fd)
        self.assertEqual(self.download()["download"]["bytes_written"], self.s.size)

    def test_private_state(self):
        self.start()
        self.s.scenario = "interrupt"
        self.download(False)
        state = self.root / ".yacli-export-state"
        self.assertEqual(state.stat().st_mode & 0o777, 0o700)
        part, = state.glob("*.part")
        marker, = state.glob("*.id")
        for path in (part, marker):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.call(False, dry_run=True, output_path=str(path))
        marker.write_bytes(b"unrelated")
        self.call(False, dry_run=True)
        self.assertEqual(part.stat().st_size, MIB)

    def test_reject_partial_symlink(self):
        self.start()
        self.s.scenario = "interrupt"
        self.download(False)
        part, = (self.root / ".yacli-export-state").glob("*.part")
        part.unlink()
        other = self.base / "untouched"
        other.write_bytes(b"original")
        part.symlink_to(other)
        self.call(False, dry_run=True)
        self.assertEqual(other.read_bytes(), b"original")

    def test_explicit_bounds_and_legacy_read(self):
        self.start()
        self.set_size(256)
        bound = dict(expected_revision=self.s.revision, expected_size=256, expected_md5=self.s.md5.upper())
        self.download(**bound)
        args = {"name": "yacli.disk.read", "arguments": {"path": REMOTE}}
        r = self.rpc("tools/call", args)
        self.assertEqual(base64.b64decode(r["result"]["structuredContent"]["data"]), UNIT[:256])
        self.set_size(2*MIB)
        r = self.rpc("tools/call", args)
        self.assertTrue(r.get("error") or r["result"].get("isError"))

    def test_limits(self):
        self.start(YACLI_DEVCAT_EXPORT_MAX_BYTES=str(MIB))
        self.call(False, dry_run=True)
        self.start(YACLI_DEVCAT_EXPORT_RESERVE_BYTES=str(2**62))
        self.call(False, dry_run=True)
        self.assertEqual(self.s.offsets, [])

    def test_mail_data_does_not_consume_export_quota(self):
        self.start(YACLI_DEVCAT_EXPORT_QUOTA_BYTES=str(3*MIB))
        mail = self.mail_root / "mail.pdf"
        mail.write_bytes(b"m"* (2*MIB))
        self.download()
        self.assertEqual(mail.read_bytes(),b"m"*(2*MIB))

    def test_quota(self):
        self.start(YACLI_DEVCAT_EXPORT_QUOTA_BYTES=str(3*MIB))
        (self.root / "other").write_bytes(b"x" * (2*MIB))
        self.call(False, dry_run=True)
        self.assertFalse(self.out.exists())

if __name__ == "__main__":
    unittest.main()
