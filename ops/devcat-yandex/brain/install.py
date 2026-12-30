#!/usr/bin/env python3
"""Изолированная выкладка BrainVPS: только утверждённые 14+2, без изменения туннеля."""
import argparse
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.request
import zipfile

from acceptance import (ADDED, CAPS, NEW, OLD, GateError, accept, canonical,
                        require, supplied_bearer, validate_catalog,
                        LIVE_BASELINE_OBSERVATION_SHA256, LIVE_BASELINE_CONTRACT_SHA256)
from scope import ExportScope

OLD_HEAD = "84c3bbec03e8362d836e6e61e7eb62785cb55f8a"
OLD_SHA = "03f1816dd8208fe3300f4a3f1291a2e86ecc1031821438a5e3eecfe31873b53b"
UID, GID = 988, 983
USER = "yacli-devcat"
SERVICE = "yacli-devcat.service"
TUNNEL_SERVICE = "yandex-devcat-tunnel.service"
TUNNEL_EXE = Path("/opt/fleet-control/tunnel-client/v0.0.21/tunnel-client")
BASE = Path("/opt/yacli-devcat")
STATE = Path("/var/lib/yacli-devcat")
DOWNLOADS = STATE / "downloads"
DROPIN = Path("/etc/systemd/system/yacli-devcat.service.d/54-yadisk-download-root.conf")
EXPORT_ENV = "YACLI_DEVCAT_DISK_EXPORT_ROOT"
DROPIN_BYTES = b"[Service]\nEnvironment=YACLI_DEVCAT_DISK_EXPORT_ROOT=/var/lib/yacli-devcat/downloads/disk-export\n"
LOCK = Path("/run/lock/yacli-devcat-deploy.lock")
MANIFEST_SCOPE = "candidate_build"
CHECKS = frozenset({"fmt", "clippy", "locked_tests", "release_build", "smoke",
                    "local_export", "catalog_compatibility", "adapter_tests", "independent_review"})
SAFE_ENV = frozenset({
    "YACLI_DEVCAT_MODE", "YACLI_DEVCAT_ACCOUNT", "YACLI_DEVCAT_ALLOWED_ACCOUNTS",
    "YACLI_DEVCAT_CAPABILITIES", "YACLI_DEVCAT_DISK_ROOTS",
    "YACLI_DEVCAT_DOWNLOAD_ROOTS", "YACLI_DEVCAT_ATTACHMENT_ROOT",
    "YACLI_DEVCAT_UPLOAD_ROOTS", "YACLI_CONFIG_DIR", "YACLI_DEVCAT_TRUST_SECURE_TUNNEL",
    "YACLI_DEVCAT_EXPORT_SYNTHETIC", EXPORT_ENV,
    "YACLI_DEVCAT_OAUTH_CLIENT_ID", "YACLI_DEVCAT_ALLOWED_ORIGINS",
    "YACLI_DEVCAT_VAULT_HELPER", "YACLI_DEVCAT_OAUTH_MAIL_FULL",
    "YACLI_MCP_HTTP_AUTH_ISSUER", "YACLI_SECRET_BACKEND", "YACLI_OAUTH_BASE_URL",
    "YACLI_DISK_DOWNLOAD_TIMEOUT_SECS", "YACLI_DISK_UPLOAD_TIMEOUT_SECS",
    "YACLI_DEVCAT_EXPORT_IDLE_SECS", "YACLI_DEVCAT_EXPORT_TOTAL_SECS",
    "YACLI_DEVCAT_EXPORT_MAX_BYTES", "YACLI_DEVCAT_EXPORT_QUOTA_BYTES",
    "YACLI_DEVCAT_EXPORT_RESERVE_BYTES",
    "YACLI_DEVCAT_MCP_TOKEN_VAULT_KEY",
})
# Direct credential value is never decoded, hashed, printed or stored.
PRESENCE_ENV = frozenset({"YACLI_MCP_HTTP_BEARER_TOKEN"})
STDIO_ENV = frozenset({"YACLI_DEVCAT_MODE", "YACLI_DEVCAT_CAPABILITIES",
                       "YACLI_DEVCAT_ACCOUNT", "YACLI_DEVCAT_ALLOWED_ACCOUNTS", "YACLI_CONFIG_DIR"})
SANDBOX_PROPERTIES = (
    "ProtectSystem", "ProtectHome", "ReadWritePaths", "ReadOnlyPaths",
    "InaccessiblePaths", "TemporaryFileSystem", "BindPaths", "BindReadOnlyPaths",
    "RootDirectory", "RootImage", "PrivateMounts", "PrivateTmp", "DynamicUser",
    "NoNewPrivileges", "RestrictNamespaces", "ProtectProc", "ProcSubset",
)
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_BINARY = 64 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def environment_digest(env, presence):
    # Stable digest of exact relevant nonsecret settings and reference names only.
    # Neither these values nor direct credential values enter the journal/report.
    return digest(canonical({"settings": {k:v for k,v in env.items() if k != EXPORT_ENV},
                             "credential_presence": sorted(presence)}))


def sandbox_digest(properties):
    require(properties.get("ProtectSystem") == "strict"
            and properties.get("ReadWritePaths", "").split() == [str(STATE)]
            and all(k in properties for k in SANDBOX_PROPERTIES), "SERVICE_SANDBOX_NOT_VERIFIED")
    return digest(canonical({k: properties[k] for k in SANDBOX_PROPERTIES}))


def valid_sha(value, length):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None


def read_fixed_file(path, maximum, owner=None):
    # Не следовать символической ссылке и проверить тот же открытый объект.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW), "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= maximum
                and not info.st_mode & 0o022
                and (owner is None or info.st_uid == owner), "UNSAFE_INPUT_FILE")
        data = f.read(maximum + 1)
        require(len(data) <= maximum and len(data) == info.st_size, "INPUT_SIZE_CHANGED")
        return data


def validate_manifest(m, report):
    require(m.get("schema_version") == 1 and m.get("state") == "LINUX_CANDIDATE_VERIFIED",
            "CANDIDATE_NOT_VERIFIED")
    head = m.get("source_head")
    require(valid_sha(head, 40) and head != OLD_HEAD and m.get("source_base") == OLD_HEAD,
            "CANDIDATE_BASE_OR_HEAD")
    require(m.get("expected_previous_head") == OLD_HEAD
            and m.get("expected_previous_sha256") == OLD_SHA, "WRONG_APPROVED_BASELINE")
    require(m.get("target") == "x86_64-unknown-linux-gnu"
            and m.get("export_root") == str(DOWNLOADS / "disk-export"),
            "TARGET_OR_EXPORT_SCOPE_CHANGED")
    for field in ("archive_sha256", "binary_sha256", "verification_sha256"):
        require(valid_sha(m.get(field), 64), "MISSING_EXACT_HASH")
    for field in ("ci_run_id", "ci_artifact_id"):
        require(type(m.get(field)) is int and m[field] > 0, "MISSING_CI_PROVENANCE")
    require(m.get("archive_member") == "yacli", "UNEXPECTED_ARCHIVE_MEMBER")
    require(m.get("live_baseline_catalog_observation_sha256") ==
            LIVE_BASELINE_OBSERVATION_SHA256, "LIVE_BASELINE_OBSERVATION_NOT_PINNED")
    require(m.get("live_baseline_catalog_contract_sha256") ==
            LIVE_BASELINE_CONTRACT_SHA256, "LIVE_BASELINE_CONTRACT_NOT_PINNED")
    for field, expected in (("capabilities", CAPS), ("baseline_catalog", OLD),
                            ("candidate_catalog", NEW), ("approved_additions", ADDED)):
        values = m.get(field)
        require(isinstance(values, list) and all(isinstance(v, str) for v in values)
                and len(values) == len(expected) and set(values) == expected,
                "MANIFEST_SCOPE_EXPANDED")
    require(digest(report) == m["verification_sha256"], "VERIFICATION_HASH_MISMATCH")
    try:
        evidence = json.loads(report)
    except ValueError:
        raise GateError("INVALID_VERIFICATION_REPORT") from None
    require(isinstance(evidence, dict) and evidence.get("scope") == MANIFEST_SCOPE
            and evidence.get("state") == "PASS", "VERIFICATION_SCOPE")
    for field in ("source_head", "source_base", "archive_sha256", "binary_sha256",
                  "ci_run_id", "ci_artifact_id", "target", "live_baseline_catalog_observation_sha256",
                  "live_baseline_catalog_contract_sha256"):
        require(evidence.get(field) == m.get(field), "VERIFICATION_PROVENANCE_MISMATCH")
    checks = evidence.get("checks")
    require(isinstance(checks, dict) and set(checks) == CHECKS
            and all(value == "PASS" for value in checks.values()), "VERIFICATION_CHECKS_FAILED")


def verified_binary(archive, manifest):
    require(len(archive) <= MAX_ARCHIVE and digest(archive) == manifest["archive_sha256"],
            "ARCHIVE_HASH_MISMATCH")
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            members = z.infolist()
            require(len(members) == 1 and members[0].filename == manifest["archive_member"],
                    "ARCHIVE_LAYOUT")
            member = members[0]
            mode = (member.external_attr >> 16) & 0o170000
            require(not member.is_dir() and mode in (0, stat.S_IFREG)
                    and 0 < member.file_size <= MAX_BINARY, "UNSAFE_ARCHIVE_MEMBER")
            with z.open(member) as f:
                data = f.read(MAX_BINARY + 1)
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as error:
        if isinstance(error, GateError):
            raise
        raise GateError("INVALID_ARCHIVE") from None
    require(len(data) == member.file_size and len(data) <= MAX_BINARY
            and digest(data) == manifest["binary_sha256"], "BINARY_HASH_MISMATCH")
    require(data[:6] == b"\x7fELF\x02\x01" and len(data) >= 20
            and int.from_bytes(data[18:20], "little") == 62, "NOT_LINUX_X86_64_ELF")
    return data


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_link(base, link, expected, target):
    require(link.is_symlink() and link.readlink() == expected, "STALE_CURRENT_LINK")
    with tempfile.TemporaryDirectory(prefix=".link-", dir=base) as tmp:
        staged = Path(tmp) / "current"
        staged.symlink_to(target)
        require(link.is_symlink() and link.readlink() == expected, "STALE_CURRENT_LINK")
        os.replace(staged, link)
        fsync_dir(base)


def ensure_absent(path, code):
    require(not path.exists() and not path.is_symlink(), code)


def protected_directory(path, owner, root_also=False):
    # Узел уже находится в доверенном каталоге root; не использовать symlink/чужую запись.
    require(path.is_absolute() and ".." not in path.parts, "UNSAFE_DIRECTORY")
    for item in [*reversed(path.parents), path]:
        info = item.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, owner)
                and not info.st_mode & 0o022, "UNSAFE_DIRECTORY")
    require(path.stat().st_uid == owner or root_also and path.stat().st_uid == 0,
            "UNEXPECTED_DIRECTORY_OWNER")


def exclusive_file(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())
    fsync_dir(path.parent)


class BrainHost:
    """Работа только с утверждёнными путями и существующими службами.

    Не создаёт пользователя, туннель, секреты, права OAuth, сетевые маршруты.
    """
    def __init__(self, bearer=None):
        self.bearer = bearer
        self.stage_dir = None
        self.scope = None
        self.new_dropin = False
        self.new_dropin_dir = False

    def command(self, *argv, timeout=30, input_bytes=None):
        result = subprocess.run(argv, input=input_bytes, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=False,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        require(result.returncode == 0, "HOST_COMMAND_FAILED")
        return result.stdout

    def properties(self, name):
        opts = ("ActiveState", "MainPID", "User", "Group", "FragmentPath", "DropInPaths") + (SANDBOX_PROPERTIES if name == SERVICE else ())
        args = [arg for prop in opts for arg in ("-p", prop)]
        output = self.command("systemctl", "show", name, *args)
        fields = dict(line.split("=", 1) for line in output.decode().splitlines() if "=" in line)
        require(fields.get("ActiveState") == "active" and fields.get("MainPID", "").isdigit()
                and int(fields["MainPID"]) > 0, "SERVICE_NOT_ACTIVE")
        return fields

    def selected_environment(self, pid):
        # /proc содержит и другие поля: не извлекать, не хранить и не печатать их значения.
        chosen = {}
        presence = set()
        with open(f"/proc/{pid}/environ", "rb") as f:
            raw = f.read(1_048_577)
        require(len(raw) <= 1_048_576, "SERVICE_ENV_LIMIT")
        for item in raw.split(b"\0"):
            name, sep, value = item.partition(b"=")
            if not sep or not name.isascii():
                continue
            key = name.decode("ascii")
            if key in SAFE_ENV:
                require(key not in chosen, "DUPLICATE_SERVICE_ENV")
                chosen[key] = value.decode("utf-8")
            elif key in PRESENCE_ENV:
                require(key not in presence, "DUPLICATE_SERVICE_ENV")
                presence.add(key)
        del raw
        return chosen, presence

    def health(self):
        # Запрос healthz только loopback; не следовать перенаправлениям.
        from acceptance import NoRedirect
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        for _ in range(20):
            try:
                with opener.open("http://127.0.0.1:8797/healthz", timeout=1) as r:
                    if r.status == 200:
                        return
            except OSError:
                pass
            time.sleep(.25)
        raise GateError("LOOPBACK_HEALTH_FAILED")

    def snapshot(self, head, sha):
        expected = BASE / "releases" / head
        protected_directory(BASE, 0)
        protected_directory(expected, 0)
        require(stat.S_IMODE(expected.stat().st_mode) == 0o755
                and expected.stat().st_gid == 0, "RELEASE_OWNERSHIP_CHANGED")
        require((BASE / "current").is_symlink()
                and (BASE / "current").resolve(strict=True) == expected, "STALE_DEPLOYED_HEAD")
        target = expected / "yacli"
        require(digest(read_fixed_file(target, MAX_BINARY, owner=0)) == sha, "DEPLOYED_BINARY_HASH")
        service = self.properties(SERVICE)
        tunnel = self.properties(TUNNEL_SERVICE)
        pid = int(service["MainPID"])
        proc = Path("/proc") / str(pid)
        require(proc.joinpath("exe").readlink() == target, "RUNNING_BINARY_PATH")
        with open(proc / "exe", "rb") as f:
            running = hashlib.file_digest(f, "sha256").hexdigest()
        require(running == sha, "RUNNING_BINARY_HASH")
        status = dict(line.split(":", 1) for line in (proc/"status").read_text().splitlines() if ":" in line)
        require(int(status["Uid"].split()[1]) == UID and int(status["Gid"].split()[1]) == GID,
                "SERVICE_IDENTITY_CHANGED")
        require(pwd.getpwuid(UID).pw_name == USER and service.get("User") == USER,
                "SERVICE_USER_CHANGED")
        tpid = int(tunnel["MainPID"])
        require((Path("/proc")/str(tpid)/"exe").readlink() == TUNNEL_EXE,
                "TUNNEL_EXECUTABLE_CHANGED")
        # Проверяем неизменный работающий экземпляр; не вызываем непроверенный CLI туннеля.
        with open(Path("/proc")/str(tpid)/"exe", "rb") as f:
            tunnel_sha = hashlib.file_digest(f, "sha256").hexdigest()
        env, presence = self.selected_environment(pid)
        require(env.get("YACLI_DEVCAT_MODE") == "1"
                and set(env.get("YACLI_DEVCAT_CAPABILITIES", "").split(",")) == CAPS
                and env.get("YACLI_DEVCAT_EXPORT_SYNTHETIC") in (None, "0"), "SERVICE_SCOPE_CHANGED")
        self.health()
        # Do not return raw secret values or reference values in the snapshot.
        # Only the small settings subset needed for local path and ACL preflight.
        return {"pid": pid, "env": {k:env[k] for k in (
                    "YACLI_DEVCAT_MODE", "YACLI_DEVCAT_CAPABILITIES",
                    "YACLI_DEVCAT_ACCOUNT", "YACLI_DEVCAT_ALLOWED_ACCOUNTS", "YACLI_CONFIG_DIR", "YACLI_DEVCAT_DISK_ROOTS",
                    "YACLI_DEVCAT_ATTACHMENT_ROOT", "YACLI_DEVCAT_UPLOAD_ROOTS",
                    "YACLI_DEVCAT_DOWNLOAD_ROOTS", EXPORT_ENV) if k in env},
                "environment_sha256": environment_digest(env, presence),
                "sandbox_sha256": sandbox_digest(service),
                "export_root": env.get(EXPORT_ENV),
                "unit_path": service.get("FragmentPath"),
                "dropins": service.get("DropInPaths", ""),
                "link_target": (BASE/"current").readlink(),
                "tunnel": (tpid, tunnel_sha, str(TUNNEL_EXE))}

    def baseline(self, manifest):
        snap = self.snapshot(OLD_HEAD, OLD_SHA)
        env = snap["env"]
        require(EXPORT_ENV not in env and "YACLI_DEVCAT_DOWNLOAD_ROOTS" not in env,
                "DOWNLOAD_ROOT_ALREADY_CONFIGURED")
        protected_directory(STATE, UID, root_also=True)
        config = Path(env.get("YACLI_CONFIG_DIR", "/nonexistent"))
        require(config.is_absolute() and config.is_relative_to(STATE)
                and config.resolve(strict=True).is_relative_to(STATE.resolve(strict=True))
                and config.is_dir(), "CONFIG_ROOT_NOT_VERIFIED")
        protected_directory(config, UID, root_also=True)
        for name in ("YACLI_DEVCAT_ATTACHMENT_ROOT", "YACLI_DEVCAT_UPLOAD_ROOTS"):
            for value in env.get(name, "").split(","):
                if not value:
                    continue
                actual = Path(value).resolve(strict=True)
                require(not DOWNLOADS.is_relative_to(actual)
                        and not actual.is_relative_to(DOWNLOADS), "LEGACY_ROOT_OVERLAP")
        ensure_absent(DOWNLOADS, "DOWNLOAD_ROOT_PREEXISTS")
        ensure_absent(DROPIN, "DROPIN_PREEXISTS")
        ensure_absent(BASE/"releases"/manifest["source_head"], "CANDIDATE_RELEASE_PREEXISTS")
        ensure_absent(BASE/("rollback-before-"+manifest["source_head"]), "ROLLBACK_POINTER_PREEXISTS")
        ensure_absent(BASE/("brain-deploy-"+manifest["source_head"]+".json"), "DEPLOYMENT_JOURNAL_PREEXISTS")
        catalog = accept(False, bearer=self.bearer)
        require(catalog["live_baseline_observation_sha256"] ==
                manifest["live_baseline_catalog_observation_sha256"]
                and catalog["old_contract_sha256"] == manifest["live_baseline_catalog_contract_sha256"],
                "LIVE_BASELINE_OBSERVATION_MISMATCH")
        self.scope = ExportScope(STATE, UID, GID)
        return snap, catalog

    def stage(self, data, manifest):
        protected_directory(BASE/"releases", 0)
        stage = Path(tempfile.mkdtemp(prefix=".brain-candidate-", dir=BASE/"releases"))
        self.stage_dir = stage
        os.chmod(stage, 0o755)
        exclusive_file(stage/"yacli", data, 0o755)
        require(digest(read_fixed_file(stage/"yacli", MAX_BINARY, owner=0)) ==
                manifest["binary_sha256"], "STAGED_HASH_MISMATCH")
        return stage/"yacli"

    def candidate_catalog(self, binary, before, baseline):
        # Настоящий кандидат в stdio без секретов, без сетевого слушателя.
        # Actual stdio does not call devcat::validate() or HTTP auth. Do not copy
        # service OAuth ID, origins, vault references, helper or account credentials.
        # account/default and config dir are necessary because tools/list constructs
        # the same exact account-schema from read-only account metadata.
        selected = {k: v for k, v in before["env"].items() if k in STDIO_ENV}
        require({"YACLI_DEVCAT_ACCOUNT", "YACLI_CONFIG_DIR",
                 "YACLI_DEVCAT_MODE", "YACLI_DEVCAT_CAPABILITIES"} <= selected.keys(),
                "CANDIDATE_CATALOG_METADATA_SCOPE_MISSING")
        messages = [
            {"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"brain-candidate","version":"1"}}},
            {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}},
        ]
        payload = b"".join(canonical(msg)+b"\n" for msg in messages)
        reply = self.command("runuser", "-u", USER, "--", "env", "-i",
                             "PATH=/usr/bin:/bin", "HOME="+str(STATE),
                             *[k+"="+v for k,v in sorted(selected.items())],
                             str(binary), "mcp", input_bytes=payload, timeout=15)
        require(len(reply) <= 2_000_000, "CANDIDATE_CATALOG_LIMIT")
        replies = [json.loads(row) for row in reply.splitlines() if row.strip()]
        require(len(replies) == 2 and "result" in replies[0] and replies[1].get("id") == 2
                and "result" in replies[1], "CANDIDATE_CATALOG_FAILED")
        require(baseline["old_contract_sha256"] == LIVE_BASELINE_CONTRACT_SHA256,
                "LIVE_BASELINE_CONTRACT_NOT_PINNED")
        validate_catalog(replies[1]["result"].get("tools"), True,
                         LIVE_BASELINE_CONTRACT_SHA256, LIVE_BASELINE_OBSERVATION_SHA256)

    def recheck(self, before):
        now = self.snapshot(OLD_HEAD, OLD_SHA)
        require(now == before, "BASELINE_CHANGED_DURING_PREPARATION")

    def record_before(self, manifest, before, baseline):
        self.journal = BASE/("brain-deploy-"+manifest["source_head"]+".json")
        # Journal contains digest evidence, not environment values/account names.
        snap = {k:v for k,v in before.items() if k != "env"}
        snap["link_target"] = str(before["link_target"])
        self.journal_data = {
            "state":"PREPARED_FOR_MUTATION", "source_head":manifest["source_head"],
            "manifest_sha256":digest(canonical(manifest)),
            "previous":snap, "baseline":baseline,
            "scope_paths": [str(DOWNLOADS), str(DOWNLOADS/"disk-export")],
            "scope_cleanup_policy": "retain_published_even_if_empty",
        }
        if self.scope:
            self.journal_data["state_directory_identity"] = self.scope.state_identity
        exclusive_file(self.journal, canonical(self.journal_data), 0o600)

    def record_outcome(self, result):
        if not hasattr(self,"journal"):
            return
        updated = dict(self.journal_data, outcome=result, state=result["state"])
        if hasattr(self, "scope_evidence"):
            updated["scope_identity"] = self.scope_evidence
        with tempfile.TemporaryDirectory(prefix=".journal-",dir=BASE) as tmp:
            candidate=Path(tmp)/"journal"
            exclusive_file(candidate,canonical(updated),0o600)
            require(read_fixed_file(self.journal,1048576,owner=0)==canonical(self.journal_data),
                    "DEPLOYMENT_JOURNAL_CHANGED")
            os.replace(candidate,self.journal)
            fsync_dir(BASE)

    def prepare_scope(self):
        # Единственное изменение конфигурации — новый путь Disk export.
        ensure_absent(DOWNLOADS, "DOWNLOAD_ROOT_PREEXISTS")
        ensure_absent(DROPIN, "DROPIN_PREEXISTS")
        require(self.scope is not None, "SCOPE_STATE_NOT_PINNED")
        self.scope.prepare()
        self.scope_evidence = self.scope.evidence()
        if not DROPIN.parent.exists():
            protected_directory(DROPIN.parent.parent, 0)
            DROPIN.parent.mkdir(mode=0o755)
            self.new_dropin_dir = True
        protected_directory(DROPIN.parent, 0)
        # Сначала полный fsync временного файла, затем атомарная публикация
        # без замены чужого drop-in. После link сразу фиксируем владение.
        with tempfile.TemporaryDirectory(prefix=".disk-export-", dir=DROPIN.parent) as tmp:
            candidate = Path(tmp)/"scope"
            exclusive_file(candidate, DROPIN_BYTES, 0o644)
            os.link(candidate, DROPIN, follow_symlinks=False)
            self.new_dropin = True
            fsync_dir(DROPIN.parent)
        self.command("systemctl", "daemon-reload")

    def activate(self, binary, manifest, before):
        head = manifest["source_head"]
        release = BASE/"releases"/head
        release.mkdir(mode=0o700)  # отказ при любом существующем назначении
        os.chown(release, 0, 0)
        data = read_fixed_file(binary, MAX_BINARY, owner=0)
        require(digest(data) == manifest["binary_sha256"], "STAGED_HASH_CHANGED")
        exclusive_file(release/"yacli", data, 0o755)
        os.chmod(release, 0o755)
        fsync_dir(release.parent)
        pointer = BASE/("rollback-before-"+head)
        pointer.symlink_to(before["link_target"])
        fsync_dir(BASE)
        now = self.snapshot(OLD_HEAD, OLD_SHA)
        self.scope.check_service_mount(now["pid"])
        require(now["pid"] == before["pid"] and now["env"] == before["env"]
                and now["environment_sha256"] == before["environment_sha256"]
                and now["sandbox_sha256"] == before["sandbox_sha256"]
                and now["tunnel"] == before["tunnel"] and now["link_target"] == before["link_target"]
                and now["unit_path"] == before["unit_path"]
                and set(now["dropins"].split()) == (set(before["dropins"].split()) | {str(DROPIN)}),
                "BASELINE_CHANGED_BEFORE_SWAP")
        self.scope.verify()
        atomic_link(BASE, BASE/"current", before["link_target"], release)
        self.command("systemctl", "restart", SERVICE, timeout=45)

    def verify_after(self, manifest, before, baseline):
        after = self.snapshot(manifest["source_head"], manifest["binary_sha256"])
        require(after["environment_sha256"] == before["environment_sha256"]
                and after["sandbox_sha256"] == before["sandbox_sha256"]
                and after["export_root"] == str(DOWNLOADS/"disk-export")
                and after["unit_path"] == before["unit_path"]
                and after["tunnel"] == before["tunnel"], "HOST_SCOPE_OR_TUNNEL_CHANGED")
        self.scope.check_service_mount(after["pid"])
        require(set(after["dropins"].split()) == (set(before["dropins"].split()) | {str(DROPIN)}),
                "UNEXPECTED_SERVICE_DROPIN")
        # Root comes from checked existing Disk ACL. Invalid output path is
        # intentionally outside the new scope, before secret/provider access.
        allowed = next((v.strip() for v in after["env"]["YACLI_DEVCAT_DISK_ROOTS"].split(",")
                        if v.strip()), None)
        require(allowed is not None, "DISK_ACL_ROOT_REQUIRED")
        result = accept(True, baseline["old_contract_sha256"], self.bearer, allowed)
        require(result["auth_mode"] == baseline["auth_mode"], "AUTH_MODE_CHANGED")
        require(result["export_output_denial_verified"], "EXPORT_OUTPUT_ACL_NOT_VERIFIED")
        self.scope.verify()
        # Detect service replacement during acceptance and the scope probe.
        require(self.snapshot(manifest["source_head"], manifest["binary_sha256"]) == after,
                "CANDIDATE_CHANGED_DURING_ACCEPTANCE")
        return dict(result, environment_sha256=after["environment_sha256"],
                    sandbox_sha256=after["sandbox_sha256"], scope_mount_verified=True)

    def remove_scope_config(self):
        # Не удалять чужой или изменённый drop-in.
        if self.new_dropin:
            protected_directory(DROPIN.parent, 0)
            require(read_fixed_file(DROPIN, 4096, owner=0) == DROPIN_BYTES,
                    "MANAGED_DROPIN_CHANGED")
            DROPIN.unlink()
            self.new_dropin = False
            fsync_dir(DROPIN.parent)
            self.command("systemctl", "daemon-reload")
        if self.new_dropin_dir:
            try:
                DROPIN.parent.rmdir()
            except OSError:
                pass
    def clean_scope_directories(self):
        # Published directories are retained even if empty; never rmdir in
        # service-mutable STATE as root. No subsequent attempt will reuse them.
        return bool(self.scope and self.scope.retained())

    def rollback(self, manifest, before, baseline, force_restart=False):
        current = BASE/"current"
        target = current.readlink()
        expected = BASE/"releases"/manifest["source_head"]
        switched = target != before["link_target"]
        if switched:
            require(current.resolve(strict=True) == expected, "ROLLBACK_LINK_CONFLICT")
            pointer = BASE/("rollback-before-"+manifest["source_head"])
            require(pointer.is_symlink() and pointer.readlink() == before["link_target"],
                    "ROLLBACK_POINTER_CONFLICT")
            require(digest(read_fixed_file(BASE/"releases"/OLD_HEAD/"yacli", MAX_BINARY, owner=0))
                    == OLD_SHA, "ROLLBACK_BINARY_HASH")
            atomic_link(BASE, current, target, before["link_target"])
        self.remove_scope_config()
        if switched or force_restart:
            self.command("systemctl", "restart", SERVICE, timeout=45)
        restored = self.snapshot(OLD_HEAD, OLD_SHA)
        require(restored["environment_sha256"] == before["environment_sha256"]
                and restored["sandbox_sha256"] == before["sandbox_sha256"]
                and restored["export_root"] == before["export_root"]
                and restored["tunnel"] == before["tunnel"]
                and restored["unit_path"] == before["unit_path"]
                and restored["dropins"] == before["dropins"], "ROLLBACK_SCOPE_CHANGED")
        restored_catalog = accept(False, baseline["old_contract_sha256"], self.bearer)
        require(restored_catalog["auth_mode"] == baseline["auth_mode"], "ROLLBACK_AUTH_CHANGED")
        return self.clean_scope_directories()

    def recover(self, manifest):
        # Явный операторский откат после прерванного процесса. Старые/новые данные
        # не удаляются, даже если выделенный каталог уже содержит файлы.
        journal = BASE/("brain-deploy-"+manifest["source_head"]+".json")
        saved = json.loads(read_fixed_file(journal,1048576,owner=0))
        require(saved.get("source_head") == manifest["source_head"]
                and saved.get("manifest_sha256") == digest(canonical(manifest)),
                "RECOVERY_JOURNAL_MISMATCH")
        before = saved["previous"]
        before["link_target"] = Path(before["link_target"])
        before["tunnel"] = tuple(before["tunnel"])
        baseline = saved["baseline"]
        require(set(baseline["tools"]) == OLD and valid_sha(baseline["old_contract_sha256"],64)
                and baseline.get("live_baseline_observation_sha256") == LIVE_BASELINE_OBSERVATION_SHA256
                and baseline.get("old_contract_sha256") == LIVE_BASELINE_CONTRACT_SHA256
                and all(valid_sha(before.get(k), 64) for k in ("environment_sha256", "sandbox_sha256")),
                "RECOVERY_BASELINE_MISMATCH")
        require((BASE/before["link_target"]).resolve(strict=True)==BASE/"releases"/OLD_HEAD
                and digest(read_fixed_file(BASE/"releases"/OLD_HEAD/"yacli",MAX_BINARY,owner=0))==OLD_SHA,
                "RECOVERY_OLD_BINARY_MISMATCH")
        if DROPIN.exists() or DROPIN.is_symlink():
            require(read_fixed_file(DROPIN,4096,owner=0)==DROPIN_BYTES,
                    "MANAGED_DROPIN_CHANGED")
            self.new_dropin=True
        # Не удаляем каталоги в ручном восстановлении: время владения уже неоднозначно.
        self.rollback(manifest,before,baseline,force_restart=True)
        return {"state":"ROLLED_BACK", "recovery":True,
                "export_files_retained":DOWNLOADS.exists() or DOWNLOADS.is_symlink(),
                "scope_cleanup_policy":"retain_published_even_if_empty"}

    def cleanup_stage(self):
        if self.scope:
            try:
                self.scope.cleanup_staging()
            finally:
                self.scope.close()
                self.scope = None
        if self.stage_dir is not None:
            # Каталог создан этим процессом; в нём только проверенный кандидат.
            binary = self.stage_dir/"yacli"
            if binary.exists():
                binary.unlink()
            self.stage_dir.rmdir()
            self.stage_dir = None


def transaction(host, manifest, data, apply=False):
    """Транзакция с внедряемой границей host для офлайн-тестов."""
    before, catalog = host.baseline(manifest)
    if not apply:
        host.cleanup_stage()
        return {"state":"BASELINE_ONLY", "source_head":manifest["source_head"],
                "catalog":catalog["tools"], "candidate_catalog_tested":False,
                "baseline_acceptance":catalog}
    mutated = False
    journaled = False
    try:
        binary = host.stage(data,manifest)
        host.candidate_catalog(binary,before,catalog)
        host.recheck(before)
        host.record_before(manifest,before,catalog)
        journaled = True
        mutated = True
        host.prepare_scope()
        host.activate(binary,manifest,before)
        current = host.verify_after(manifest,before,catalog)
        result = {"state":"DEPLOYED_LOOPBACK_VERIFIED", "source_head":manifest["source_head"],
                  "catalog":current["tools"], "acceptance":current, "external_tunnel_verified":False}
    except BaseException as error:
        code = str(error) if isinstance(error,GateError) else type(error).__name__
        if not mutated:
            result = {"state":"BLOCKED_PREPARE", "code":code}
        else:
            try:
                retained = host.rollback(manifest,before,catalog)
                result = {"state":"ROLLED_BACK", "code":code, "export_files_retained":retained,
                          "retained_paths": [str(DOWNLOADS), str(DOWNLOADS/"disk-export")] if retained else [],
                          "scope_cleanup_policy":"retain_published_even_if_empty"}
            except BaseException as rollback_error:
                reason = str(rollback_error) if isinstance(rollback_error,GateError) else type(rollback_error).__name__
                result = {"state":"ROLLBACK_BLOCKED", "code":code, "rollback_code":reason}
    finally:
        try:
            host.cleanup_stage()
        except Exception:
            # Остаток staging не меняет подтверждённое состояние работающей службы.
            if "result" in locals():
                result["stage_cleanup_failed"] = True
    if journaled:
        try:
            host.record_outcome(result)
        except Exception:
            result["journal_update_failed"] = True
    return result


@contextlib.contextmanager
def deploy_lock():
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd,"rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and info.st_nlink == 1 and not info.st_mode & 0o077, "UNSAFE_DEPLOY_LOCK")
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--verification-report", required=True, type=Path)
    parser.add_argument("--bearer-fd", type=int)
    action=parser.add_mutually_exclusive_group()
    action.add_argument("--apply", action="store_true")
    action.add_argument("--rollback", action="store_true")
    args = parser.parse_args()
    try:
        require(os.geteuid() == 0 and platform.system()=="Linux"
                and platform.machine()=="x86_64", "WRONG_PRIVILEGED_HOST")
        manifest = json.loads(read_fixed_file(args.manifest, 65536, owner=0))
        report = read_fixed_file(args.verification_report, 1048576, owner=0)
        validate_manifest(manifest,report)
        data = verified_binary(read_fixed_file(args.archive,MAX_ARCHIVE,owner=0),manifest)
        host = BrainHost(supplied_bearer(args.bearer_fd))
        if args.apply or args.rollback:
            require(platform.node()=="brainvps", "WRONG_HOSTNAME")
            with deploy_lock():
                result = host.recover(manifest) if args.rollback else transaction(host, manifest, data, True)
        else:
            require(platform.node()=="brainvps", "WRONG_HOSTNAME")
            result = transaction(host, manifest, data, False)
    except Exception as error:
        code = str(error) if isinstance(error,GateError) else type(error).__name__
        result = {"state":"BLOCKED", "code":code}
    print(json.dumps(result,ensure_ascii=False))
    ok = result["state"] in ("BASELINE_ONLY","DEPLOYED_LOOPBACK_VERIFIED") or args.rollback and result["state"] == "ROLLED_BACK"
    return 0 if ok and not result.get("journal_update_failed") and not result.get("stage_cleanup_failed") else 1

if __name__=="__main__":
    raise SystemExit(main())
