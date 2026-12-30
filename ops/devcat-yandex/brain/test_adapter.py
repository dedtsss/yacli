"""Полностью офлайн: фиктивные данные, tempdir, настоящий loopback только тестового MCP."""
import copy
import contextlib
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

import acceptance as ac
import install as ins
import scope as sc


def catalog(candidate=False):
    items=[]
    for name in sorted(ac.NEW if candidate else ac.OLD):
        schema={"type":"object","properties":{},"required":[]}
        annotations={"readOnlyHint":True}
        if name=="yacli.mail.attachment.export":
            schema["properties"]={"uid":{},"output_name":{}}
            schema["required"]=["uid","output_name"]
            annotations["readOnlyHint"]=False
        if name=="yacli.disk.download":
            schema["properties"]={k:{} for k in ("path","output_path","expected_revision",
              "expected_size","expected_md5","review_sha256","dry_run","force")}
            schema["properties"]["force"]={"enum":[False]}
            annotations["readOnlyHint"]=False
        if name=="yacli.disk.download.status":
            schema["required"]=["path","output_path","expected_revision","expected_size","expected_md5"]
        schema["properties"]["account"]={"type":"string","enum":["fictional-account"],
                                         "default":"fictional-account"}
        items.append({"name":name,"inputSchema":schema,"annotations":annotations})
    return items


def manifest_artifact():
    data = b"\x7fELF\x02\x01" + b"\0"*12 + b"\x3e\x00" + b"synthetic-not-executable"
    buffer=io.BytesIO()
    with zipfile.ZipFile(buffer,"w") as z:
        z.writestr("yacli",data)
    archive=buffer.getvalue()
    m={"schema_version":1,"state":"LINUX_CANDIDATE_VERIFIED","source_head":"a"*40,
       "source_base":ins.OLD_HEAD,"expected_previous_head":ins.OLD_HEAD,
       "expected_previous_sha256":ins.OLD_SHA,"target":"x86_64-unknown-linux-gnu",
       "export_root":str(ins.DOWNLOADS/"disk-export"),"archive_sha256":ins.digest(archive),
       "binary_sha256":ins.digest(data),"archive_member":"yacli","ci_run_id":1,"ci_artifact_id":2,
       "capabilities":sorted(ac.CAPS),"baseline_catalog":sorted(ac.OLD),
       "candidate_catalog":sorted(ac.NEW),"approved_additions":sorted(ac.ADDED),
       "live_baseline_catalog_observation_sha256":ac.LIVE_BASELINE_OBSERVATION_SHA256,
       "live_baseline_catalog_contract_sha256":ac.LIVE_BASELINE_CONTRACT_SHA256}
    report=ac.canonical(dict({k:m[k] for k in ("source_head","source_base","archive_sha256",
        "binary_sha256","ci_run_id","ci_artifact_id","target",
        "live_baseline_catalog_observation_sha256","live_baseline_catalog_contract_sha256")}, scope="candidate_build",
        state="PASS",checks={k:"PASS" for k in ins.CHECKS}))
    m["verification_sha256"]=ins.digest(report)
    return m,archive,report,data


class CatalogTests(unittest.TestCase):
    def setUp(self):
        _, self.fingerprint = ac.validate_catalog(catalog())

    def test_exact_delta(self):
        new,fp=ac.validate_catalog(catalog(True),True,self.fingerprint)
        self.assertEqual(set(new),ac.NEW)
        self.assertEqual(fp,self.fingerprint)

    def test_pinned_observation_checks_original_order_and_default_serialization(self):
        items = catalog()
        pinned = hashlib.sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()
        self.assertEqual(ac.baseline_observation(items), pinned)
        ac.validate_catalog(catalog(True), True, self.fingerprint, pinned)
        with self.assertRaisesRegex(ac.GateError, "PINNED_LIVE_CATALOG_CHANGED"):
            ac.validate_catalog(list(reversed(items)), observation=pinned)
        modified = copy.deepcopy(items)
        modified[0]["description"] = "drift"
        with self.assertRaisesRegex(ac.GateError, "PINNED_LIVE_CATALOG_CHANGED"):
            ac.validate_catalog(modified, observation=pinned)

    def test_missing_pdf_rejected(self):
        new=[v for v in catalog(True) if v["name"]!="yacli.mail.attachment.read_pdf"]
        with self.assertRaisesRegex(ac.GateError,"CATALOG_ADDED_REMOVED"):
            ac.validate_catalog(new,True,self.fingerprint)

    def test_extra_method_rejected(self):
        new=catalog(True)+[{"name":"yacli.mail.forward"}]
        with self.assertRaisesRegex(ac.GateError,"CATALOG_ADDED_REMOVED"):
            ac.validate_catalog(new,True,self.fingerprint)

    def test_duplicate_rejected(self):
        items=catalog(True)
        with self.assertRaisesRegex(ac.GateError,"CATALOG_DUPLICATE"):
            ac.validate_catalog(items+[items[0]],True,self.fingerprint)

    def test_old_schema_changed_rejected(self):
        items=catalog(True)
        item=next(v for v in items if v["name"]=="yacli.mail.attachment.export")
        item["inputSchema"]["properties"]["output_path"]={}
        with self.assertRaises(ac.GateError):
            ac.validate_catalog(items,True,self.fingerprint)

    def test_old_annotation_changed_rejected(self):
        items=catalog(True)
        item=next(v for v in items if v["name"]=="yacli.disk.upload")
        item["annotations"]["readOnlyHint"]=False
        with self.assertRaisesRegex(ac.GateError,"OLD_CATALOG_SCHEMA_CHANGED"):
            ac.validate_catalog(items,True,self.fingerprint)

    def test_status_not_exact_rejected(self):
        items=catalog(True)
        item=next(v for v in items if v["name"]=="yacli.disk.download.status")
        item["inputSchema"]["required"].remove("expected_md5")
        with self.assertRaisesRegex(ac.GateError,"STATUS_CONTRACT_CHANGED"):
            ac.validate_catalog(items,True,self.fingerprint)


class ManifestTests(unittest.TestCase):
    def test_verified_exact_archive(self):
        m,archive,report,data=manifest_artifact()
        ins.validate_manifest(m,report)
        self.assertEqual(ins.verified_binary(archive,m),data)

    def test_artifact_tamper(self):
        m,archive,report,data=manifest_artifact()
        with self.assertRaisesRegex(ac.GateError,"ARCHIVE_HASH_MISMATCH"):
            ins.verified_binary(archive+b"x",m)
        m["binary_sha256"]="f"*64
        with self.assertRaisesRegex(ac.GateError,"BINARY_HASH_MISMATCH"):
            ins.verified_binary(archive,m)

    def test_report_tamper(self):
        m,archive,report,data=manifest_artifact()
        with self.assertRaisesRegex(ac.GateError,"VERIFICATION_HASH_MISMATCH"):
            ins.validate_manifest(m,report+b" ")

    def test_manifest_broad_caps_or_extra(self):
        m,arc,report,data=manifest_artifact()
        for field in ("capabilities","candidate_catalog","approved_additions"):
            altered=copy.deepcopy(m)
            altered[field].append("unsafe-extra")
            with self.assertRaisesRegex(ac.GateError,"MANIFEST_SCOPE_EXPANDED"):
                ins.validate_manifest(altered,report)

    def test_manifest_unpinned_observation_rejected(self):
        m,arc,report,data=manifest_artifact()
        m["live_baseline_catalog_observation_sha256"]="f"*64
        with self.assertRaisesRegex(ac.GateError,"LIVE_BASELINE_OBSERVATION_NOT_PINNED"):
            ins.validate_manifest(m, report)

    def test_v5_blocked(self):
        m=json.loads((Path(__file__).parent/"manifest-v5-blocked.json").read_text())
        with self.assertRaisesRegex(ac.GateError,"CANDIDATE_NOT_VERIFIED"):
            ins.validate_manifest(m,b"")
        self.assertIsNone(m["binary_sha256"])
        self.assertEqual(set(m["baseline_catalog"])-set(m["candidate_catalog"]),
                         {"yacli.mail.attachment.read_pdf","yacli.mail.invite.inspect"})

    def test_archive_multiple_member_rejected(self):
        m,arc,report,data=manifest_artifact()
        b=io.BytesIO()
        with zipfile.ZipFile(b,"w") as z:
            z.writestr("yacli",data)
            z.writestr("../outside",b"x")
        m["archive_sha256"]=ins.digest(b.getvalue())
        with self.assertRaisesRegex(ac.GateError,"ARCHIVE_LAYOUT"):
            ins.verified_binary(b.getvalue(),m)


class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_POST(self):
        server=self.server
        if server.bearer and self.headers.get("Authorization")!="Bearer "+server.bearer:
            self.send_response(401)
            self.send_header("Content-Length","0")
            self.end_headers()
            return
        obj=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method=obj["method"]
        reply={"jsonrpc":"2.0","id":obj["id"]}
        if method=="initialize":
            reply["result"]={"capabilities":{"tools":{}}}
        elif method=="tools/list":
            reply["result"]={"tools":server.catalog}
        elif method=="tools/call":
            name=obj["params"]["name"]
            args=obj["params"]["arguments"]
            server.calls.append((name,args))
            if server.bad_deny and name==ac.FORBIDDEN[0]:
                reply["result"]={"unexpected":True}
            elif name in ac.FORBIDDEN and args.get("account")==ac.DENIED_ACCOUNT:
                reply["error"]={"message":"MCP capability denied"}
            elif name=="yacli.mail.folders" and args.get("account") in (ac.DENIED_ACCOUNT,123):
                reply["error"]={"message":"MCP account denied"}
            elif name in ac.ADDED or name=="yacli.disk.list":
                if args.get("account")==ac.DENIED_ACCOUNT:
                    reply["error"]={"message":"MCP account denied"}
                elif ".." in args["path"]:
                    reply["error"]={"message":"Disk path contains unsafe segment"}
                elif name in ac.ADDED and args.get("output_path")=="/__yacli_acceptance_must_not_create__":
                    reply["error"]={"message":"Папка сохранения находится вне разрешенных корневых папок"}
                else:
                    reply["error"]={"message":"unexpected test operation"}
            else:
                reply["error"]={"message":"unexpected test operation"}
        else:
            reply["error"]={"message":"unexpected"}
        body=ac.canonical(reply)
        self.send_response(200)
        self.send_header("Mcp-Session-Id","fixture-session")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class HttpTests(unittest.TestCase):
    def fixture(self, candidate=True, bearer=None, bad_deny=False):
        server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Fixture)
        server.catalog=catalog(candidate);server.bearer=bearer
        server.bad_deny=bad_deny;server.calls=[]
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        p=patch.object(ac,"ENDPOINT","http://127.0.0.1:"+str(server.server_port))
        p.start();self.addCleanup(p.stop)
        pin=patch.object(ac, "LIVE_BASELINE_OBSERVATION_SHA256", ac.baseline_observation(catalog()))
        pin.start();self.addCleanup(pin.stop)
        contract=patch.object(ac, "LIVE_BASELINE_CONTRACT_SHA256", ac.old_fingerprint(ac.catalog_map(catalog())))
        contract.start();self.addCleanup(contract.stop)
        return server

    def test_bearer_and_denies(self):
        server=self.fixture(bearer="fictional")
        _,fingerprint=ac.validate_catalog(catalog())
        result=ac.accept(True,fingerprint,"fictional","disk:/fixture")
        self.assertEqual(result["auth_mode"],"bearer")
        self.assertEqual(len(result["tools"]),16)
        self.assertEqual(len(server.calls),len(ac.FORBIDDEN)+3+6)
        self.assertTrue(result["export_output_denial_verified"])
        self.assertEqual({name for name, args in server.calls if name in ac.ADDED}, ac.ADDED)

    def test_live_catalog_pin_drift_blocks_before_probes(self):
        server=self.fixture()
        server.catalog[2]["description"]="changed old method"
        with self.assertRaisesRegex(ac.GateError,"PINNED_LIVE_CATALOG_CHANGED"):
            ac.accept(True)
        self.assertEqual(server.calls, [])

    def test_cli_without_valid_disk_root_does_not_claim_output_deny(self):
        server=self.fixture()
        result=ac.accept(True)
        self.assertFalse(result["export_output_denial_verified"])
        self.assertEqual(len(server.calls),len(ac.FORBIDDEN)+3+4)

    def test_denied_account_proven_before_any_call_even_if_catalog_pinned(self):
        server=self.fixture()
        for item in server.catalog:
            item["inputSchema"]["properties"]["account"]["enum"].append(ac.DENIED_ACCOUNT)
        with patch.object(ac,"LIVE_BASELINE_OBSERVATION_SHA256",ac.baseline_observation(server.catalog)), \
             patch.object(ac,"LIVE_BASELINE_CONTRACT_SHA256",ac.old_fingerprint(ac.catalog_map(server.catalog))):
            with self.assertRaisesRegex(ac.GateError,"DENIED_ACCOUNT_NOT_PROVEN"):
                ac.accept(True)
        self.assertEqual(server.calls, [])

    def test_denial_failure_blocks(self):
        self.fixture(bad_deny=True)
        _,fp=ac.validate_catalog(catalog())
        with self.assertRaisesRegex(ac.GateError,"ACL_NEGATIVE_PROBE_NOT_CONFIRMED"):
            ac.accept(True,fp)

    def test_bearer_missing_blocks(self):
        self.fixture(bearer="fictional")
        with self.assertRaisesRegex(ac.GateError,"AUTH_BASELINE_UNAVAILABLE"):
            ac.accept(True)


class FakeHost:
    def __init__(self,fail=None):
        self.fail=fail; self.calls=[]
    def record(self,name):
        self.calls.append(name)
        if self.fail==name:
            raise ac.GateError("FIXTURE_"+name.upper())
    def baseline(self,m):
        self.record("baseline")
        return {"old":True},{"tools":sorted(ac.OLD),"old_contract_sha256":"c"*64}
    def stage(self,data,m):
        self.record("stage");return "synthetic-binary"
    def candidate_catalog(self,b,before,baseline):self.record("candidate_catalog")
    def recheck(self,before):self.record("recheck")
    def record_before(self,m,before,baseline):self.record("record_before")
    def prepare_scope(self):self.record("prepare_scope")
    def activate(self,b,m,before):self.record("activate")
    def verify_after(self,m,before,baseline):
        self.record("verify_after");return {"tools":sorted(ac.NEW)}
    def rollback(self,m,before,baseline):
        self.record("rollback");return False
    def cleanup_stage(self):self.record("cleanup_stage")
    def record_outcome(self,result):self.record("record_outcome")


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.m,_,_,self.data=manifest_artifact()

    def test_stale_base_no_mutation(self):
        host=FakeHost("baseline")
        with self.assertRaisesRegex(ac.GateError,"FIXTURE_BASELINE"):
            ins.transaction(host,self.m,self.data,True)
        self.assertEqual(host.calls,["baseline"])

    def test_dry_preflight_no_mutation(self):
        host=FakeHost()
        result=ins.transaction(host,self.m,self.data,False)
        self.assertEqual(result["state"],"BASELINE_ONLY")
        self.assertEqual(host.calls,["baseline","cleanup_stage"])

    def test_catalog_denied_pre_switch(self):
        host=FakeHost("candidate_catalog")
        result=ins.transaction(host,self.m,self.data,True)
        self.assertEqual(result["state"],"BLOCKED_PREPARE")
        self.assertNotIn("prepare_scope",host.calls)
        self.assertNotIn("activate",host.calls)
        self.assertIn("cleanup_stage",host.calls)

    def test_changed_base_pre_switch(self):
        host=FakeHost("recheck")
        result=ins.transaction(host,self.m,self.data,True)
        self.assertEqual(result["state"],"BLOCKED_PREPARE")
        self.assertNotIn("prepare_scope",host.calls)

    def test_activation_or_readonly_failure_rolls_back(self):
        for failure in ("prepare_scope","activate","verify_after"):
            host=FakeHost(failure)
            result=ins.transaction(host,self.m,self.data,True)
            self.assertEqual(result["state"],"ROLLED_BACK")
            self.assertIn("rollback",host.calls)
            self.assertIn("record_outcome",host.calls)

    def test_success_only_after_verify(self):
        host=FakeHost()
        result=ins.transaction(host,self.m,self.data,True)
        self.assertEqual(result["state"],"DEPLOYED_LOOPBACK_VERIFIED")
        self.assertFalse(result["external_tunnel_verified"])
        self.assertEqual(host.calls[:8],["baseline","stage","candidate_catalog","recheck",
                                        "record_before","prepare_scope","activate","verify_after"])

    def test_rollback_failure_explicit(self):
        class Broken(FakeHost):
            def rollback(self,*args):
                raise ac.GateError("ROLLBACK_FIXTURE_FAILURE")
        result=ins.transaction(Broken("verify_after"),self.m,self.data,True)
        self.assertEqual(result["state"],"ROLLBACK_BLOCKED")
        self.assertEqual(result["rollback_code"],"ROLLBACK_FIXTURE_FAILURE")


class FilesystemTests(unittest.TestCase):
    def test_atomic_swap_and_stale(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);old=root/"old";new=root/"new"
            old.mkdir();new.mkdir()
            current=root/"current";current.symlink_to(old)
            ins.atomic_link(root,current,old,new)
            self.assertEqual(current.readlink(),new)
            with self.assertRaisesRegex(ac.GateError,"STALE_CURRENT_LINK"):
                ins.atomic_link(root,current,old,old)
            self.assertEqual(current.readlink(),new)
            ins.atomic_link(root,current,new,old)
            self.assertEqual(current.readlink(),old)

    def test_scope_config_contains_only_new_root(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name); state=root/"state";state.mkdir()
            down=state/"downloads";dropdir=root/"unit.d";drop=dropdir/"managed.conf"
            host=ins.BrainHost();commands=[]
            host.command=lambda *args,**kw:commands.append(args) or b""
            with contextlib.ExitStack() as stack:
                for key,value in (("STATE",state),("DOWNLOADS",down),("DROPIN",drop),
                                  ("UID",os.getuid()),("GID",os.getgid())):
                    stack.enter_context(patch.object(ins,key,value))
                stack.enter_context(patch.object(ins,"protected_directory",lambda *a,**k:None))
                old_read=ins.read_fixed_file
                stack.enter_context(patch.object(ins,"read_fixed_file",lambda path,maximum,owner=None:old_read(path,maximum)))
                stack.enter_context(patch.object(sc, "ROOT_OWNER", os.getuid()))
                host.scope=sc.ExportScope(state, os.getuid(), os.getgid())
                host.prepare_scope()
                self.assertEqual(drop.read_bytes(),ins.DROPIN_BYTES)
                self.assertEqual((down/"disk-export").stat().st_mode & 0o777,0o700)
                self.assertEqual(down.stat().st_mode & 0o777,0o700)
                host.remove_scope_config()
                self.assertTrue(host.clean_scope_directories())
                host.cleanup_stage()
            self.assertTrue(down.exists())
            self.assertFalse(drop.exists())
            self.assertEqual(commands,[("systemctl","daemon-reload"),("systemctl","daemon-reload")])

    def test_actual_rollback_filesystem_preserves_nonempty_export(self):
        # Привилегированные наблюдения подменены, файловый откат — настоящий tempdir.
        with tempfile.TemporaryDirectory() as name:
            base=Path(name)/"base";base.mkdir()
            releases=base/"releases";releases.mkdir()
            old=releases/ins.OLD_HEAD;old.mkdir()
            new=releases/("a"*40);new.mkdir()
            old_data=b"synthetic-old"
            (old/"yacli").write_bytes(old_data)
            current=base/"current";current.symlink_to(new)
            (base/("rollback-before-"+"a"*40)).symlink_to(old)
            down=Path(name)/"downloads";down.mkdir()
            export=down/"disk-export";export.mkdir()
            (export/"retain").write_bytes(b"fixture")
            dropdir=Path(name)/"dropin";dropdir.mkdir()
            drop=dropdir/"managed.conf";drop.write_bytes(ins.DROPIN_BYTES)
            before={"environment_sha256":"a"*64,"sandbox_sha256":"b"*64,
                    "export_root":None,"tunnel":(1,"sha","path"),
                    "unit_path":"unit","dropins":"","link_target":old}
            host=ins.BrainHost();host.new_dropin=True
            from types import SimpleNamespace
            host.scope=SimpleNamespace(retained=lambda: True)
            host.command=lambda *args,**kw:b""
            host.snapshot=lambda *args:dict(before)
            baseline={"old_contract_sha256":"c"*64,"auth_mode":"trusted-loopback"}
            orig_read=ins.read_fixed_file
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(ins,"BASE",base))
                stack.enter_context(patch.object(ins,"DROPIN",drop))
                stack.enter_context(patch.object(ins,"OLD_SHA",ins.digest(old_data)))
                stack.enter_context(patch.object(ins,"read_fixed_file",lambda path,maximum,owner=None:orig_read(path,maximum)))
                stack.enter_context(patch.object(ins,"accept",lambda *a,**k:dict(baseline)))
                stack.enter_context(patch.object(ins,"protected_directory",lambda *a,**k:None))
                retained=host.rollback({"source_head":"a"*40},before,baseline)
            self.assertTrue(retained)
            self.assertEqual(current.readlink(),old)
            self.assertFalse(drop.exists())
            self.assertEqual((export/"retain").read_bytes(),b"fixture")


class ScopeFdTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.state=self.root/"state"
        self.state.mkdir(mode=0o700)
        p=patch.object(sc, "ROOT_OWNER", os.getuid())
        p.start()
        self.addCleanup(p.stop)
        self.scope=sc.ExportScope(self.state, os.getuid(), os.getgid())
        self.addCleanup(self.scope.close)

    def test_publication_never_uses_path_chown_or_chmod(self):
        with patch.object(os,"chown",side_effect=AssertionError("path chown")),              patch.object(os,"chmod",side_effect=AssertionError("path chmod")):
            self.scope.prepare()
        self.scope.verify()
        dest=self.state/"downloads"/"disk-export"
        self.assertEqual(dest.stat().st_ino, os.fstat(self.scope.fds["export"]).st_ino)
        self.assertEqual(dest.stat().st_mode & 0o777, 0o700)
        self.assertTrue(all(not os.get_inheritable(fd) for fd in self.scope.fds.values()))
        self.scope.cleanup_staging()
        self.assertTrue(dest.exists())

    def test_existing_or_racing_target_never_overwritten(self):
        original=sc.publish_no_replace
        def race(*args):
            (self.state/"downloads").mkdir()
            (self.state/"downloads"/"foreign").write_bytes(b"foreign")
            return original(*args)
        with patch.object(sc,"publish_no_replace",side_effect=race):
            with self.assertRaises(FileExistsError):
                self.scope.prepare()
        self.assertTrue(self.scope.retained())
        self.scope.cleanup_staging()
        self.assertEqual((self.state/"downloads"/"foreign").read_bytes(),b"foreign")

    def test_fd_chown_does_not_follow_replaced_staging_name(self):
        # Even with a synthetic actor privileged enough to enter the root-only
        # staging area, fchown/fchmod remain bound to the previously opened FD.
        foreign=self.root/"foreign"
        foreign.mkdir(mode=0o755)
        original=self.scope.private
        happened=False
        def race(fd):
            nonlocal happened
            if fd==self.scope.fds.get("export") and not happened:
                happened=True
                staged=self.root/self.scope.stage_name/"downloads"
                (staged/"disk-export").rename(staged/"original")
                (staged/"disk-export").symlink_to(foreign, target_is_directory=True)
            return original(fd)
        with patch.object(self.scope,"private",side_effect=race):
            with self.assertRaisesRegex(ac.GateError,"SCOPE_DIRECTORY_REPLACED"):
                self.scope.prepare()
        self.assertTrue(happened)
        self.assertEqual(foreign.stat().st_mode & 0o777, 0o755)
        self.assertFalse((self.state/"downloads").exists())
        with self.assertRaisesRegex(ac.GateError,"SCOPE_DIRECTORY_REPLACED"):
            self.scope.cleanup_staging()

    def test_service_replaces_published_dir_with_symlink(self):
        self.scope.prepare()
        down=self.state/"downloads"
        other=self.root/"foreign"
        other.mkdir()
        (other/"retain").write_bytes(b"foreign")
        original=down.with_name("moved")
        down.rename(original)
        down.symlink_to(other,target_is_directory=True)
        with self.assertRaisesRegex(ac.GateError,"SCOPE_DIRECTORY_REPLACED"):
            self.scope.verify()
        self.scope.cleanup_staging()
        self.assertTrue(down.is_symlink())
        self.assertTrue((original/"disk-export").is_dir())
        self.assertEqual((other/"retain").read_bytes(),b"foreign")

    def test_state_replacement_refused_before_publish(self):
        moved=self.state.with_name("moved")
        self.state.rename(moved)
        self.state.mkdir()
        with self.assertRaisesRegex(ac.GateError,"SCOPE_DIRECTORY_REPLACED"):
            self.scope.prepare()
        self.assertEqual(list(self.state.iterdir()),[])
        self.assertEqual(list(moved.iterdir()),[])

    def test_unnamed_probe_leaves_no_files(self):
        self.scope.prepare()
        self.scope.check_service_mount(os.getpid())
        self.assertEqual(list((self.state/"downloads"/"disk-export").iterdir()),[])
        self.scope.cleanup_staging()

    def test_staged_private_objects_not_reused_after_fchmod_failure(self):
        with patch.object(os,"fchmod",side_effect=OSError("synthetic fail")):
            with self.assertRaises(OSError):
                self.scope.prepare()
        stage=self.root/self.scope.stage_name
        self.assertTrue(stage.is_dir())
        self.scope.cleanup_staging()
        self.assertFalse(stage.exists())
        self.assertFalse((self.state/"downloads").exists())


class ConfigEvidenceTests(unittest.TestCase):
    def test_config_digest_detects_existing_values_without_recording_them(self):
        config={"YACLI_DEVCAT_OAUTH_CLIENT_ID":"synthetic-id",
                "YACLI_DEVCAT_ALLOWED_ORIGINS":"https://synthetic.invalid",
                "YACLI_DEVCAT_VAULT_HELPER":"synthetic-helper",
                "YACLI_DEVCAT_MCP_TOKEN_VAULT_KEY":"synthetic-reference"}
        original=ins.environment_digest(config, {"YACLI_MCP_HTTP_BEARER_TOKEN"})
        same=dict(config, **{ins.EXPORT_ENV: "/dedicated/disk-export"})
        self.assertEqual(ins.environment_digest(same, {"YACLI_MCP_HTTP_BEARER_TOKEN"}), original)
        for key in config:
            changed=dict(config, **{key:"other"})
            self.assertNotEqual(ins.environment_digest(changed, {"YACLI_MCP_HTTP_BEARER_TOKEN"}), original)
        self.assertNotEqual(ins.environment_digest(config, set()), original)
        self.assertEqual(len(original),64)

    def test_sandbox_baseline_is_exact_and_changes_detected(self):
        props={key:"" for key in ins.SANDBOX_PROPERTIES}
        props.update(ProtectSystem="strict", ReadWritePaths=str(ins.STATE))
        original=ins.sandbox_digest(props)
        changed=dict(props, ReadOnlyPaths="/some/path")
        self.assertNotEqual(ins.sandbox_digest(changed), original)
        for bad in (dict(props, ProtectSystem="full"),
                    dict(props, ReadWritePaths=str(ins.STATE)+" /extra")):
            with self.assertRaisesRegex(ac.GateError,"SERVICE_SANDBOX_NOT_VERIFIED"):
                ins.sandbox_digest(bad)

    def test_journal_and_stdio_no_raw_settings(self):
        host=ins.BrainHost()
        manifest,_,_,_=manifest_artifact()
        before={"link_target":Path("/synthetic/old"),
                "env":{"YACLI_DEVCAT_MODE":"1","YACLI_DEVCAT_CAPABILITIES":",".join(sorted(ac.CAPS)),
                       "YACLI_DEVCAT_OAUTH_CLIENT_ID":"synthetic-do-not-emit",
                       "YACLI_DEVCAT_VAULT_HELPER":"synthetic-do-not-emit",
                       "YACLI_CONFIG_DIR":"/synthetic/config",
                       "YACLI_DEVCAT_ACCOUNT":"synthetic-account",
                       "YACLI_DEVCAT_ALLOWED_ACCOUNTS":"synthetic-account"},
                "environment_sha256":"a"*64,"sandbox_sha256":"b"*64}
        baseline={"tools":sorted(ac.OLD),"old_contract_sha256":ac.old_fingerprint(ac.catalog_map(catalog()))}
        with tempfile.TemporaryDirectory() as name:
            with patch.object(ins,"BASE",Path(name)):
                host.record_before(manifest,before,baseline)
                self.assertNotIn(b"synthetic-do-not-emit",host.journal.read_bytes())
                self.assertNotIn(b'"env":',host.journal.read_bytes())
        calls=[]
        host.command=lambda *argv,**kw: calls.append(argv) or (
            ac.canonical({"id":1,"result":{}})+b"\n"+
            ac.canonical({"id":2,"result":{"tools":catalog(True)}})+b"\n")
        with patch.object(ins,"LIVE_BASELINE_OBSERVATION_SHA256",ac.baseline_observation(catalog())),              patch.object(ins,"LIVE_BASELINE_CONTRACT_SHA256",baseline["old_contract_sha256"]):
            host.candidate_catalog(Path("/synthetic/bin"),before,baseline)
        self.assertNotIn("synthetic-do-not-emit",str(calls))
        self.assertNotIn("YACLI_DEVCAT_VAULT_HELPER",str(calls))
        self.assertIn("YACLI_CONFIG_DIR=/synthetic/config",str(calls))
        self.assertIn("YACLI_DEVCAT_ACCOUNT=synthetic-account",str(calls))

if __name__=="__main__":
    unittest.main()
