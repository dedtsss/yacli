#!/usr/bin/env python3
"""Изолированная выкладка BrainVPS: только утверждённые 14+2, без изменения туннеля."""
import argparse
import contextlib
import fcntl
import hashlib
import grp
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
from scope import ExportScope, publish_no_replace

OLD_HEAD = "84c3bbec03e8362d836e6e61e7eb62785cb55f8a"
OLD_SHA = "03f1816dd8208fe3300f4a3f1291a2e86ecc1031821438a5e3eecfe31873b53b"
UID, GID = 988, 983
USER = "yacli-devcat"
SERVICE = "yacli-devcat.service"
TUNNEL_SERVICE = "yandex-devcat-tunnel.service"
TUNNEL_EXE = Path("/opt/fleet-control/tunnel-client/v0.0.21/tunnel-client")
TUNNEL_SHA = "4919b37dc9da3dc6e39a78e271a6b6984c11b6f16b481d603b976f538a9ed87d"
APP_UNIT = Path("/etc/systemd/system/yacli-devcat.service")
TUNNEL_UNIT = Path("/etc/systemd/system/yandex-devcat-tunnel.service")
APP_UNIT_SHA = "55c5218d9b359e5b7bb7a0827c2db490254a4d42918619869aa9512b1360eb07"
TUNNEL_UNIT_SHA = "ba1550ca70fffb3dc3641a39bbfc29815178a3fe403f0731bee7c8c154f4a89b"
TUNNEL_REQUIRES = frozenset({SERVICE, "system.slice", "sysinit.target", "-.mount"})
# Explicit one-time read-only evidence for the failed V6.1 attempt.
PRIOR_HEAD = "a463bf8d9f081a9390c510422a30ccb32e1bfb2c"
PRIOR_BINARY_SHA = "5ecd1e2747044ae17e45304c12984eb33702023431b5ae68f85ebde3823b27b9"
PRIOR_MANIFEST_SHA = "fa901396dd550a9d4a3ed421c14cb5458d23e33d0512ff14e85e4cc507fcd4ee"
PRIOR_JOURNAL_SHA = "ae499542344479db98120e8b78f186e32cbfc49341d2394607081d504c4d9654"
PRIOR_ENV_SHA = "9a03b7e075f89d025876ef470d59c63e7162a3385b02722d24a09c731d2f9477"
PRIOR_SANDBOX_SHA = "7a614c6a617f3b8a1a9be005e04eaaa2ad3b781ac28d2676e7efe2f6cb0746d1"
PRIOR_PIDS = (1016, 1448)
RESTORED_PIDS = (98177, 98197)
PRIOR_SCOPE = {"state": [64769,11010079,988,983,493],
               "downloads": [64769,10758917,988,983,448],
               "export": [64769,10758918,988,983,448]}
READY_SECONDS = 30
READY_POLL = .25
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
# Only read non-secret effective unit properties; exact original unit bytes
# are hashed without displaying their contents. Compare both unit security
# digests including optional properties (absence itself is part of the digest).
SECURITY_PROPERTIES = SANDBOX_PROPERTIES + (
    "Type", "User", "Group", "SupplementaryGroups", "CapabilityBoundingSet",
    "AmbientCapabilities", "RestrictAddressFamilies", "SystemCallFilter",
    "ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups",
    "ProtectKernelLogs", "PrivateDevices", "PrivateUsers", "LockPersonality",
    "MemoryDenyWriteExecute", "RestrictRealtime", "RestrictSUIDSGID",
    "UMask", "DevicePolicy", "DeviceAllow", "IPAddressAllow", "IPAddressDeny",
)
DEPENDENCY_PROPERTIES = ("Requires", "After", "Wants", "PartOf", "BindsTo", "Requisite", "Before", "Conflicts")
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
    require(valid_sha(head, 40) and head not in (OLD_HEAD, PRIOR_HEAD) and m.get("source_base") == OLD_HEAD,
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


def root_exact_file(path, maximum, mode):
    protected_directory(path.parent, 0)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW), "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == mode and info.st_nlink == 1
                and info.st_size <= maximum, "ROOT_EVIDENCE_FILE_UNSAFE")
        data = f.read(maximum + 1)
        require(len(data) == info.st_size, "ROOT_EVIDENCE_FILE_CHANGED")
        return data


def unit_contract(fields, name, allow_missing_managed=False):
    app = name == SERVICE
    unit, sha, user = (APP_UNIT, APP_UNIT_SHA, USER) if app else (TUNNEL_UNIT, TUNNEL_UNIT_SHA, "yacli-tunnel")
    require(fields.get("FragmentPath") == str(unit)
            and fields.get("Type") == "simple" and fields.get("User") == user
            and fields.get("Group") == user, "UNIT_IDENTITY_CHANGED")
    require(digest(root_exact_file(unit, 1048576, 0o644)) == sha, "UNIT_FILE_HASH_CHANGED")
    dropins = fields.get("DropInPaths", "").split()
    require(dropins == [] or app and dropins == [str(DROPIN)], "UNIT_DROPINS_CHANGED")
    if dropins:
        # Only recovery of a journalled owned rollback may observe systemd's
        # stale loaded path after our unlink and before daemon-reload.
        missing = not DROPIN.exists() and not DROPIN.is_symlink()
        if not (allow_missing_managed and app and missing):
            require(root_exact_file(DROPIN, 4096, 0o644) == DROPIN_BYTES, "MANAGED_DROPIN_CHANGED")
    require(all(key in fields for key in SANDBOX_PROPERTIES + ("Requires", "After")),
            "UNIT_EFFECTIVE_PROPERTIES_MISSING")
    if not app:
        require(set(fields["Requires"].split()) == TUNNEL_REQUIRES
                and SERVICE in fields["After"].split(), "TUNNEL_DEPENDENCY_CHANGED")
    return {"fragment_sha256": sha,
            "security_sha256": digest(canonical({key: fields.get(key) for key in SECURITY_PROPERTIES})),
            "dependencies_sha256": digest(canonical({key: sorted(fields[key].split())
                         if key in fields else None for key in DEPENDENCY_PROPERTIES})),
            "managed_dropin": bool(dropins)}


def unit_generation(fields, active=False):
    require(fields.get("MainPID", "").isdigit()
            and fields.get("ActiveState") in {"active","inactive","activating","deactivating","reloading","failed"},
            "UNIT_STATE_INVALID")
    pid = int(fields["MainPID"])
    invocation = fields.get("InvocationID", "")
    if active:
        require(fields["ActiveState"] != "failed", "SERVICE_FAILED")
        require(fields["ActiveState"] == "active" and pid > 0, "SERVICE_NOT_ACTIVE")
        require(valid_sha(invocation,32) and invocation != "0"*32, "SERVICE_INVOCATION_UNVERIFIED")
    elif pid:
        require(valid_sha(invocation,32) and invocation != "0"*32, "SERVICE_INVOCATION_UNVERIFIED")
    return pid, invocation


def remaining(deadline, maximum):
    if deadline is None:
        return maximum
    delay = deadline - time.monotonic()
    require(delay > 0, "SERVICE_READY_TIMEOUT")
    return min(delay, maximum)


def prior_adoption_evidence(saved, current, catalog, manifest):
    # The pinned digest authenticates this exact previous journal; additionally
    # verify its semantics, all current restored baseline evidence and new head.
    before, baseline = saved.get("previous", {}), saved.get("baseline", {})
    old = str(BASE/"releases"/OLD_HEAD)
    require(manifest["source_head"] not in (OLD_HEAD, PRIOR_HEAD)
            and saved.get("source_head") == PRIOR_HEAD
            and saved.get("manifest_sha256") == PRIOR_MANIFEST_SHA
            and saved.get("state") == "ROLLBACK_BLOCKED"
            and saved.get("outcome") == {"code":"SERVICE_NOT_ACTIVE",
                    "rollback_code":"SERVICE_NOT_ACTIVE","state":"ROLLBACK_BLOCKED"},
            "ADOPTION_PRIOR_JOURNAL_STATE")
    require(saved.get("scope_cleanup_policy") == "retain_published_even_if_empty"
            and saved.get("scope_paths") == [str(DOWNLOADS),str(DOWNLOADS/"disk-export")]
            and saved.get("state_directory_identity") == PRIOR_SCOPE["state"]
            and saved.get("scope_identity") == PRIOR_SCOPE, "ADOPTION_PRIOR_SCOPE_MISMATCH")
    require(before == {"dropins":"","environment_sha256":PRIOR_ENV_SHA,"export_root":None,
                "link_target":old,"pid":PRIOR_PIDS[0],"sandbox_sha256":PRIOR_SANDBOX_SHA,
                "tunnel":[PRIOR_PIDS[1],TUNNEL_SHA,str(TUNNEL_EXE)],"unit_path":str(APP_UNIT)},
            "ADOPTION_PRIOR_BASELINE_MISMATCH")
    require(baseline == catalog and baseline.get("state") == "PASS"
            and baseline.get("phase") == "baseline" and baseline.get("auth_mode") == "trusted-loopback"
            and baseline.get("denied_probes") == 18
            and baseline.get("export_output_denial_verified") is False
            and baseline.get("scope") == "loopback_catalog_no_provider_requests"
            and baseline.get("live_baseline_observation_sha256") == LIVE_BASELINE_OBSERVATION_SHA256
            and baseline.get("old_contract_sha256") == LIVE_BASELINE_CONTRACT_SHA256
            and baseline.get("tools") == sorted(OLD), "ADOPTION_PRIOR_CATALOG_MISMATCH")
    require(current["environment_sha256"] == PRIOR_ENV_SHA
            and current["sandbox_sha256"] == PRIOR_SANDBOX_SHA
            and current["export_root"] is None and current["dropins"] == ""
            and current["unit_path"] == str(APP_UNIT)
            and current["link_target"] == Path(old)
            and current["pid"] == RESTORED_PIDS[0]
            and current["tunnel"] == (RESTORED_PIDS[1],TUNNEL_SHA,str(TUNNEL_EXE)),
            "ADOPTION_RESTORED_BASELINE_CHANGED")
    return PRIOR_SCOPE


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
    def __init__(self, bearer=None, readopt=False):
        self.bearer = bearer
        self.stage_dir = None
        self.scope = None
        self.new_dropin = False
        self.new_dropin_dir = False
        self.readopt = readopt
        self.restart_started = False
        self.ready_candidate = None

    def command(self, *argv, timeout=30, input_bytes=None):
        result = subprocess.run(argv, input=input_bytes, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=False,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        require(result.returncode == 0, "HOST_COMMAND_FAILED")
        return result.stdout

    def properties(self, name, deadline=None):
        opts = ("ActiveState", "MainPID", "InvocationID", "FragmentPath", "DropInPaths") + SECURITY_PROPERTIES + DEPENDENCY_PROPERTIES
        args = [arg for prop in opts for arg in ("-p", prop)]
        output = self.command("systemctl", "show", name, *args, timeout=remaining(deadline,5))
        require(len(output) <= 1_048_576, "UNIT_PROPERTIES_LIMIT")
        fields = dict(line.split("=", 1) for line in output.decode().splitlines() if "=" in line)
        return fields

    def observe_units(self, deadline=None, allow_missing_managed=False):
        service = self.properties(SERVICE,deadline)
        tunnel = self.properties(TUNNEL_SERVICE,deadline)
        contracts = {"app":unit_contract(service,SERVICE,allow_missing_managed),
                     "tunnel":unit_contract(tunnel,TUNNEL_SERVICE)}
        return service,tunnel,contracts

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

    def health(self, deadline=None):
        # One bounded loopback probe. Only own restart readiness retries it.
        from acceptance import NoRedirect
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        try:
            with opener.open("http://127.0.0.1:8797/healthz", timeout=remaining(deadline,1)) as r:
                if r.status == 200:
                    return
        except OSError:
            pass
        raise GateError("LOOPBACK_HEALTH_FAILED")

    def generation_transition(self, service, tunnel, contracts, expected_contracts,
                              original, deadline):
        require(expected_contracts is not None and contracts == expected_contracts,
                "SERVICE_CHANGED_DURING_OBSERVATION")
        require(service["ActiveState"] != "failed" and tunnel["ActiveState"] != "failed",
                "SERVICE_FAILED")
        actual = (unit_generation(service),unit_generation(tunnel))
        require(actual != original or service["ActiveState"] != "active"
                or tunnel["ActiveState"] != "active", "UNEXPLAINED_PROCESS_DISAPPEARANCE")
        raise GateError("EXPECTED_SERVICE_GENERATION_TRANSITION")

    def snapshot(self, head, sha, deadline=None, expected_contracts=None):
        expected = BASE / "releases" / head
        protected_directory(BASE, 0)
        protected_directory(expected, 0)
        require(stat.S_IMODE(expected.stat().st_mode) == 0o755
                and expected.stat().st_gid == 0, "RELEASE_OWNERSHIP_CHANGED")
        require((BASE / "current").is_symlink()
                and (BASE / "current").resolve(strict=True) == expected, "STALE_DEPLOYED_HEAD")
        target = expected / "yacli"
        require(digest(read_fixed_file(target, MAX_BINARY, owner=0)) == sha, "DEPLOYED_BINARY_HASH")
        service,tunnel,contracts = self.observe_units(deadline)
        require(expected_contracts is None or contracts == expected_contracts,
                "RESTART_UNIT_CONTRACT_CHANGED")
        pid, invocation = unit_generation(service,active=True)
        tpid, tunnel_invocation = unit_generation(tunnel,active=True)
        try:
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
            require((Path("/proc")/str(tpid)/"exe").readlink() == TUNNEL_EXE,
                    "TUNNEL_EXECUTABLE_CHANGED")
            # Проверяем неизменный работающий экземпляр; не вызываем непроверенный CLI туннеля.
            with open(Path("/proc")/str(tpid)/"exe", "rb") as f:
                tunnel_sha = hashlib.file_digest(f, "sha256").hexdigest()
            require(tunnel_sha == TUNNEL_SHA,"TUNNEL_BINARY_HASH_CHANGED")
            tunnel_status = dict(line.split(":",1) for line in
                                 (Path("/proc")/str(tpid)/"status").read_text().splitlines() if ":" in line)
            require(int(tunnel_status["Uid"].split()[1]) == pwd.getpwnam("yacli-tunnel").pw_uid
                    and int(tunnel_status["Gid"].split()[1]) == grp.getgrnam("yacli-tunnel").gr_gid,
                    "TUNNEL_SERVICE_IDENTITY_CHANGED")
            env, presence = self.selected_environment(pid)
        except FileNotFoundError:
            # Retry a missing /proc entry only inside our own restart window
            # and only if a fresh exact unit/dependency observation proves a
            # generation transition. Not missing binaries, units, or files.
            if expected_contracts is None:
                raise
            fresh_app,fresh_tunnel,fresh_contracts = self.observe_units(deadline)
            self.generation_transition(fresh_app,fresh_tunnel,fresh_contracts,expected_contracts,
                                       ((pid,invocation),(tpid,tunnel_invocation)),deadline)
        protected_directory(TUNNEL_EXE.parent,0)
        require(digest(read_fixed_file(TUNNEL_EXE,MAX_BINARY,owner=0)) == TUNNEL_SHA,
                "TUNNEL_BINARY_HASH_CHANGED")
        require(env.get("YACLI_DEVCAT_MODE") == "1"
                and set(env.get("YACLI_DEVCAT_CAPABILITIES", "").split(",")) == CAPS
                and env.get("YACLI_DEVCAT_EXPORT_SYNTHETIC") in (None, "0"), "SERVICE_SCOPE_CHANGED")
        self.health(deadline)
        # Re-read nonsecret systemd identities/contracts after all process and
        # health checks. Do not mix observations across a service replacement.
        end_service,end_tunnel,end_contracts = self.observe_units(deadline)
        require(end_contracts == contracts,"SERVICE_CHANGED_DURING_OBSERVATION")
        if (end_service["ActiveState"] != "active" or end_tunnel["ActiveState"] != "active"
                or unit_generation(end_service) != (pid,invocation)
                or unit_generation(end_tunnel) != (tpid,tunnel_invocation)):
            self.generation_transition(end_service,end_tunnel,end_contracts,expected_contracts,
                                       ((pid,invocation),(tpid,tunnel_invocation)),deadline)
        # Do not return raw secret values or reference values in the snapshot.
        # Only the small settings subset needed for local path and ACL preflight.
        return {"pid": pid, "invocation":invocation, "tunnel_invocation":tunnel_invocation,
                "unit_contracts":contracts, "env": {k:env[k] for k in (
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

    def prior_artifacts(self, old_target):
        prior = BASE/("brain-deploy-"+PRIOR_HEAD+".json")
        raw = root_exact_file(prior,1048576,0o600)
        require(digest(raw) == PRIOR_JOURNAL_SHA, "ADOPTION_PRIOR_JOURNAL_HASH")
        release = BASE/"releases"/PRIOR_HEAD
        protected_directory(release,0)
        require(stat.S_IMODE(release.stat().st_mode) == 0o755
                and release.stat().st_gid == 0
                and digest(root_exact_file(release/"yacli",MAX_BINARY,0o755)) == PRIOR_BINARY_SHA,
                "ADOPTION_PRIOR_RELEASE_CHANGED")
        pointer = BASE/("rollback-before-"+PRIOR_HEAD)
        require(pointer.is_symlink() and pointer.readlink() == old_target,
                "ADOPTION_PRIOR_POINTER_CHANGED")
        return raw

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
        if not self.readopt:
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
        try:
            if self.readopt:
                raw = self.prior_artifacts(snap["link_target"])
                proof = prior_adoption_evidence(json.loads(raw),snap,catalog,manifest)
                self.scope.adopt(proof)
                self.adopted_journal_sha = digest(raw)
            require(self.snapshot(OLD_HEAD,OLD_SHA) == snap, "BASELINE_CHANGED_DURING_ACL")
        except BaseException:
            self.scope.close()
            self.scope = None
            raise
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
        if self.readopt:
            self.prior_artifacts(before["link_target"])
            self.scope.verify()

    def record_before(self, manifest, before, baseline):
        self.journal = BASE/("brain-deploy-"+manifest["source_head"]+".json")
        # Journal contains digest evidence, not environment values/account names.
        snap = {k:v for k,v in before.items() if k != "env"}
        snap["link_target"] = str(before["link_target"])
        self.journal_data = {
            "state":"PREPARED_FOR_MUTATION", "phase":"PREPARED", "source_head":manifest["source_head"],
            "manifest_sha256":digest(canonical(manifest)),
            "previous":snap, "baseline":baseline,
            "scope_paths": [str(DOWNLOADS), str(DOWNLOADS/"disk-export")],
            "scope_cleanup_policy": "retain_published_even_if_empty",
        }
        if self.readopt:
            self.journal_data["adopted_previous_journal_sha256"] = self.adopted_journal_sha
        if self.scope:
            self.journal_data["state_directory_identity"] = self.scope.state_identity
        exclusive_file(self.journal, canonical(self.journal_data), 0o600)

    def checkpoint(self, **fields):
        # Durably journal intent BEFORE controlled pointer/restart side effects.
        if not hasattr(self,"journal"):
            return
        updated = dict(self.journal_data, **fields)
        if hasattr(self, "scope_evidence"):
            updated["scope_identity"] = self.scope_evidence
        if hasattr(self, "restored_evidence"):
            updated["restored"] = self.restored_evidence
        with tempfile.TemporaryDirectory(prefix=".journal-",dir=BASE) as tmp:
            candidate=Path(tmp)/"journal"
            exclusive_file(candidate,canonical(updated),0o600)
            require(root_exact_file(self.journal,1048576,0o600)==canonical(self.journal_data),
                    "DEPLOYMENT_JOURNAL_CHANGED")
            os.replace(candidate,self.journal)
            fsync_dir(BASE)
        # Keep the canonical JSON representation (tuples become lists).
        self.journal_data = json.loads(canonical(updated))

    def record_outcome(self, result):
        fields={"outcome":result,"state":result["state"]}
        if result["state"] == "ROLLED_BACK":
            fields["phase"]="ROLLBACK_COMPLETE"
        elif result["state"] == "DEPLOYED_LOOPBACK_VERIFIED":
            fields["phase"]="DEPLOYED"
        self.checkpoint(**fields)

    def prepare_scope(self):
        # Единственное изменение конфигурации — новый путь Disk export.
        ensure_absent(DROPIN, "DROPIN_PREEXISTS")
        require(self.scope is not None, "SCOPE_STATE_NOT_PINNED")
        if self.readopt:
            require(self.scope.adopted, "ADOPTION_SCOPE_NOT_PINNED")
            # Prior journal and both retained directories are never modified.
            self.prior_artifacts(Path(self.journal_data["previous"]["link_target"]))
            self.scope.verify()
        else:
            ensure_absent(DOWNLOADS, "DOWNLOAD_ROOT_PREEXISTS")
            self.scope.prepare()
        self.scope_evidence = self.scope.evidence()
        if not DROPIN.parent.exists():
            protected_directory(DROPIN.parent.parent, 0)
            DROPIN.parent.mkdir(mode=0o755)
            self.new_dropin_dir = True
        protected_directory(DROPIN.parent, 0)
        # Сначала полный fsync временного файла, затем атомарная публикация
        # без замены чужого drop-in и без временного второго hardlink: даже
        # при остановке сразу после rename опубликованный inode имеет nlink=1.
        with tempfile.TemporaryDirectory(prefix=".disk-export-", dir=DROPIN.parent) as tmp:
            candidate = Path(tmp)/"scope"
            exclusive_file(candidate, DROPIN_BYTES, 0o644)
            info=candidate.lstat()
            self.checkpoint(dropin_identity=[info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)])
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            source_fd=os.open(tmp,flags)
            try:
                dest_fd=os.open(DROPIN.parent,flags)
                try:
                    publish_no_replace(source_fd,"scope",dest_fd,DROPIN.name)
                    self.new_dropin = True
                    actual=os.stat(DROPIN.name,dir_fd=dest_fd,follow_symlinks=False)
                    require(stat.S_ISREG(actual.st_mode) and actual.st_nlink==1
                            and (actual.st_dev,actual.st_ino,actual.st_uid,actual.st_gid,
                                 stat.S_IMODE(actual.st_mode)) ==
                                (info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)),
                            "MANAGED_DROPIN_IDENTITY_CHANGED")
                    os.fsync(dest_fd)
                    os.fsync(source_fd)
                finally:
                    os.close(dest_fd)
            finally:
                os.close(source_fd)
        self.command("systemctl", "daemon-reload")

    @staticmethod
    def expected_units(before, managed):
        return {"app":dict(before["unit_contracts"]["app"],managed_dropin=managed),
                "tunnel":dict(before["unit_contracts"]["tunnel"])}

    @staticmethod
    def generations(snap):
        return ((snap["pid"],snap["invocation"]),
                (snap["tunnel"][0],snap["tunnel_invocation"]))

    def verify_contract(self, snap, before, managed, exported):
        require(snap["environment_sha256"] == before["environment_sha256"]
                and snap["sandbox_sha256"] == before["sandbox_sha256"]
                and snap["unit_contracts"] == self.expected_units(before,managed)
                and snap["unit_path"] == before["unit_path"]
                and snap["dropins"] == (str(DROPIN) if managed else before["dropins"])
                and snap["export_root"] == (str(DOWNLOADS/"disk-export") if exported else before["export_root"])
                and snap["tunnel"][1:] == before["tunnel"][1:],
                "HOST_SCOPE_OR_TUNNEL_CHANGED")

    def transition_units(self, before, managed, expected_generations=None):
        service,tunnel,contracts = self.observe_units()
        require(contracts == self.expected_units(before,managed), "RESTART_UNIT_CONTRACT_CHANGED")
        pair = (unit_generation(service),unit_generation(tunnel))
        if expected_generations is not None:
            require(service["ActiveState"] == tunnel["ActiveState"] == "active"
                    and pair == expected_generations, "UNEXPECTED_SERVICE_REPLACEMENT")
        if tunnel["ActiveState"] == "active" and pair[1][0]:
            proc = Path("/proc")/str(pair[1][0])/"exe"
            require(proc.readlink() == TUNNEL_EXE,"TUNNEL_EXECUTABLE_CHANGED")
            with open(proc,"rb") as f:
                require(hashlib.file_digest(f,"sha256").hexdigest() == TUNNEL_SHA,
                        "TUNNEL_BINARY_HASH_CHANGED")
        return pair

    def wait_ready(self, head, sha, before, managed, exported, generation):
        # Called only directly after our own app restart. No unknown error is
        # retried; once a ready pair is observed it must stay exactly the same.
        deadline = time.monotonic()+READY_SECONDS
        while True:
            remaining(deadline,READY_SECONDS)
            try:
                first = self.snapshot(head,sha,deadline,self.expected_units(before,managed))
            except GateError as error:
                if str(error) not in {"SERVICE_NOT_ACTIVE","LOOPBACK_HEALTH_FAILED","EXPECTED_SERVICE_GENERATION_TRANSITION"}:
                    raise
                time.sleep(remaining(deadline,READY_POLL))
                continue
            remaining(deadline,READY_SECONDS)
            self.verify_contract(first,before,managed,exported)
            require(self.generations(first)[0] != generation[0]
                    and first["invocation"] != generation[0][1], "APP_RESTART_NOT_PROVEN")
            require(first["tunnel"][0] == generation[1][0]
                    or first["tunnel_invocation"] != generation[1][1], "TUNNEL_RESTART_NOT_PROVEN")
            time.sleep(remaining(deadline,READY_POLL))
            second = self.snapshot(head,sha,deadline,self.expected_units(before,managed))
            require(second == first, "SERVICES_CHANGED_AFTER_READY")
            remaining(deadline,READY_SECONDS)
            return second

    def restart_application(self, head, sha, before, managed, exported, expected_generations=None,
                            recovery_manifest=None, recovery_pair=None):
        # Prove the existing dependency and exact unit/security fingerprints
        # immediately before our sole restart command. The tunnel is never
        # directly restarted. Only this call opens a bounded generation window.
        generation = self.transition_units(before,managed,expected_generations)
        if recovery_manifest is not None:
            checked = self.inspect_recovery_pair(recovery_manifest,before)
            require(checked["pair"] == generation == recovery_pair,
                    "RECOVERY_GENERATION_CHANGED_BEFORE_RESTART")
        self.checkpoint(phase=("ROLLBACK_RESTART_INTENT" if head == OLD_HEAD else "CANDIDATE_RESTART_INTENT"),
                        restart_generation=generation)
        # Journal fsync is another boundary: confirm no replacement since
        # observing the generation we intend to restart.
        if recovery_manifest is not None:
            checked=self.inspect_recovery_pair(recovery_manifest,before)
            require(checked["pair"]==generation,"RECOVERY_GENERATION_CHANGED_BEFORE_RESTART")
        else:
            require(self.transition_units(before,managed,expected_generations)==generation,
                    "UNEXPECTED_SERVICE_REPLACEMENT")
        self.restart_started = True
        self.command("systemctl", "restart", SERVICE, timeout=45)
        ready = self.wait_ready(head,sha,before,managed,exported,generation)
        self.checkpoint(phase=("ROLLBACK_READY" if head == OLD_HEAD else "CANDIDATE_READY"),
                        ready_generation=self.generations(ready))
        return ready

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
        self.verify_contract(now,before,managed=True,exported=False)
        require(now["env"] == before["env"] and now["link_target"] == before["link_target"]
                and self.generations(now) == self.generations(before),
                "BASELINE_CHANGED_BEFORE_SWAP")
        self.scope.check_service_mount(now["pid"])
        self.scope.verify()
        if self.readopt:
            self.prior_artifacts(before["link_target"])
        require(self.snapshot(OLD_HEAD,OLD_SHA) == now,"BASELINE_CHANGED_BEFORE_SWAP")
        self.checkpoint(phase="SWITCH_INTENT",switch_generation=self.generations(now))
        atomic_link(BASE, BASE/"current", before["link_target"], release)
        self.ready_candidate = self.restart_application(
            head,manifest["binary_sha256"],before,True,True,self.generations(now))

    def verify_after(self, manifest, before, baseline):
        require(self.ready_candidate is not None,"CANDIDATE_RESTART_NOT_VERIFIED")
        after = self.snapshot(manifest["source_head"], manifest["binary_sha256"])
        require(after == self.ready_candidate,"CANDIDATE_CHANGED_AFTER_READY")
        self.verify_contract(after,before,managed=True,exported=True)
        self.scope.check_service_mount(after["pid"])
        # Root comes from checked existing Disk ACL. Invalid output path is
        # intentionally outside the new scope, before secret/provider access.
        allowed = next((v.strip() for v in after["env"]["YACLI_DEVCAT_DISK_ROOTS"].split(",")
                        if v.strip()), None)
        require(allowed is not None, "DISK_ACL_ROOT_REQUIRED")
        result = accept(True, baseline["old_contract_sha256"], self.bearer, allowed)
        require(result["auth_mode"] == baseline["auth_mode"], "AUTH_MODE_CHANGED")
        require(result["export_output_denial_verified"], "EXPORT_OUTPUT_ACL_NOT_VERIFIED")
        self.scope.verify()
        if self.readopt:
            self.prior_artifacts(before["link_target"])
        # Detect service replacement during acceptance and the scope probe.
        require(self.snapshot(manifest["source_head"], manifest["binary_sha256"]) == after,
                "CANDIDATE_CHANGED_DURING_ACCEPTANCE")
        return dict(result, environment_sha256=after["environment_sha256"],
                    sandbox_sha256=after["sandbox_sha256"], scope_mount_verified=True,
                    app_pid=after["pid"], tunnel_pid=after["tunnel"][0],
                    tunnel_binary_sha256=after["tunnel"][1], unit_contracts=after["unit_contracts"])

    def remove_scope_config(self):
        # Не удалять чужой или изменённый drop-in.
        if self.new_dropin:
            protected_directory(DROPIN.parent, 0)
            require(read_fixed_file(DROPIN, 4096, owner=0) == DROPIN_BYTES,
                    "MANAGED_DROPIN_CHANGED")
            if hasattr(self,"journal_data"):
                info=DROPIN.lstat()
                require([info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)]
                        == self.journal_data.get("dropin_identity"),"MANAGED_DROPIN_IDENTITY_CHANGED")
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

    def rollback(self, manifest, before, baseline, recovery=False):
        current = BASE/"current"
        target = current.readlink()
        expected = BASE/"releases"/manifest["source_head"]
        switched = target != before["link_target"]
        # When readiness never completed after our own restart, service(s) may
        # still be activating/inactive. Verify exact unit contracts and capture
        # actual generations, but do not require a ready candidate before restoring.
        # Outside that window, an unrelated generation change is a blocker.
        if self.ready_candidate is not None:
            expected_generations = self.generations(self.ready_candidate)
        elif switched and (self.restart_started or recovery):
            expected_generations = None
        else:
            expected_generations = self.generations(before)
        managed = self.new_dropin
        if switched:
            require(current.resolve(strict=True) == expected, "ROLLBACK_LINK_CONFLICT")
            pointer = BASE/("rollback-before-"+manifest["source_head"])
            require(pointer.is_symlink() and pointer.readlink() == before["link_target"],
                    "ROLLBACK_POINTER_CONFLICT")
            require(digest(read_fixed_file(BASE/"releases"/OLD_HEAD/"yacli",MAX_BINARY,owner=0))
                    == OLD_SHA, "ROLLBACK_BINARY_HASH")
            # Refuse unexpected unit/identity change *before* mutating pointer.
            pair = self.transition_units(before,managed,expected_generations)
            self.checkpoint(phase="ROLLBACK_POINTER_INTENT",rollback_generation=pair)
            atomic_link(BASE, current, target, before["link_target"])
            self.remove_scope_config()
            if pair==self.generations(before):
                # If the original pair is still observed (including a failed
                # restart command), prove the actual unchanged active old
                # executable, not just symlink/PID, and avoid a needless restart.
                observation=self.inspect_recovery_pair(manifest,before)
                require(observation["kind"]=="OLD" and observation["app_active"]
                        and observation["tunnel_active"] and not observation["managed"]
                        and observation["pair"]==pair==self.generations(before),
                        "ROLLBACK_UNEXPECTED_SERVICE_REPLACEMENT")
                restored=self.snapshot(OLD_HEAD,OLD_SHA)
                require(self.generations(restored)==pair,"ROLLBACK_UNEXPECTED_SERVICE_REPLACEMENT")
            else:
                # If the failed forward restart never became ready, the pair could
                # be inactive and naturally transition during daemon-reload. Only
                # this already-open own restart window allows that uncertainty.
                restored = self.restart_application(OLD_HEAD,OLD_SHA,before,False,False,
                            pair if expected_generations is not None else None)
        else:
            # No switch: no restart as a side effect of rollback, even recovery.
            service,tunnel,contracts = self.observe_units()
            require(contracts in (self.expected_units(before,False),self.expected_units(before,managed))
                    and (unit_generation(service,active=True),unit_generation(tunnel,active=True))
                        == self.generations(before), "ROLLBACK_UNEXPECTED_SERVICE_REPLACEMENT")
            # Persist ownership/rollback intent even when current never switched:
            # recovery can recognize our unlink interrupted before daemon-reload.
            self.checkpoint(phase="ROLLBACK_POINTER_INTENT",rollback_generation=self.generations(before))
            self.remove_scope_config()
            restored = self.snapshot(OLD_HEAD,OLD_SHA)
            self.verify_contract(restored,before,False,False)
            require(self.generations(restored)==self.generations(before),
                    "ROLLBACK_UNEXPECTED_SERVICE_REPLACEMENT")
        self.verify_contract(restored,before,False,False)
        restored_catalog = accept(False, baseline["old_contract_sha256"], self.bearer)
        require(restored_catalog == baseline, "ROLLBACK_CATALOG_CHANGED")
        require(self.snapshot(OLD_HEAD,OLD_SHA)==restored, "ROLLBACK_CHANGED_AFTER_READY")
        self.restored_evidence = {"app_pid":restored["pid"],"tunnel_pid":restored["tunnel"][0],
              "generation":self.generations(restored),
              "environment_sha256":restored["environment_sha256"],
              "sandbox_sha256":restored["sandbox_sha256"],"unit_contracts":restored["unit_contracts"]}
        return self.clean_scope_directories()

    def inspect_recovery_pair(self, manifest, before, allow_missing_managed=False):
        # Journal ownership never authorizes an arbitrary process. Observe exact
        # unit contracts and executable/UID/GID for every reported live PID.
        service,tunnel,contracts = self.observe_units(allow_missing_managed=allow_missing_managed)
        managed=contracts["app"]["managed_dropin"]
        require(contracts == self.expected_units(before,managed),"RECOVERY_UNIT_CONTRACT_CHANGED")
        pair=(unit_generation(service),unit_generation(tunnel))
        kind="INACTIVE"
        if pair[0][0]:
            proc=Path("/proc")/str(pair[0][0])
            binary=proc.joinpath("exe").readlink()
            known={BASE/"releases"/OLD_HEAD/"yacli":("OLD",OLD_SHA),
                   BASE/"releases"/manifest["source_head"]/"yacli":("CANDIDATE",manifest["binary_sha256"])}
            require(binary in known,"RECOVERY_UNKNOWN_APP_EXECUTABLE")
            kind,sha=known[binary]
            with open(proc/"exe","rb") as f:
                require(hashlib.file_digest(f,"sha256").hexdigest()==sha,"RECOVERY_APP_HASH_CHANGED")
            status=dict(line.split(":",1) for line in (proc/"status").read_text().splitlines() if ":" in line)
            require(int(status["Uid"].split()[1])==UID and int(status["Gid"].split()[1])==GID,
                    "RECOVERY_APP_IDENTITY_CHANGED")
            env,presence=self.selected_environment(pair[0][0])
            require(environment_digest(env,presence)==before["environment_sha256"]
                    and env.get(EXPORT_ENV)==(before["export_root"] if kind=="OLD" else str(DOWNLOADS/"disk-export")),
                    "RECOVERY_APP_ENVIRONMENT_CHANGED")
        else:
            require(service["ActiveState"]!="active","RECOVERY_ACTIVE_WITHOUT_PID")
        if pair[1][0]:
            proc=Path("/proc")/str(pair[1][0])
            require(proc.joinpath("exe").readlink()==TUNNEL_EXE,"TUNNEL_EXECUTABLE_CHANGED")
            with open(proc/"exe","rb") as f:
                require(hashlib.file_digest(f,"sha256").hexdigest()==TUNNEL_SHA,"TUNNEL_BINARY_HASH_CHANGED")
            status=dict(line.split(":",1) for line in (proc/"status").read_text().splitlines() if ":" in line)
            require(int(status["Uid"].split()[1])==pwd.getpwnam("yacli-tunnel").pw_uid
                    and int(status["Gid"].split()[1])==grp.getgrnam("yacli-tunnel").gr_gid,
                    "TUNNEL_SERVICE_IDENTITY_CHANGED")
        else:
            require(tunnel["ActiveState"]!="active","RECOVERY_ACTIVE_WITHOUT_PID")
        protected_directory(TUNNEL_EXE.parent,0)
        require(digest(read_fixed_file(TUNNEL_EXE,MAX_BINARY,owner=0))==TUNNEL_SHA,
                "TUNNEL_BINARY_HASH_CHANGED")
        service2,tunnel2,contracts2=self.observe_units(allow_missing_managed=allow_missing_managed)
        require(contracts2==contracts and (unit_generation(service2),unit_generation(tunnel2))==pair
                and service2["ActiveState"]==service["ActiveState"]
                and tunnel2["ActiveState"]==tunnel["ActiveState"],"RECOVERY_PAIR_CHANGED_DURING_OBSERVATION")
        return {"pair":pair,"kind":kind,"app_active":service["ActiveState"]=="active",
                "tunnel_active":tunnel["ActiveState"]=="active","managed":managed}

    @staticmethod
    def same_or_stopped_pair(current, previous):
        # A nonready member may have disappeared during a previously journalled
        # own transition. Never accept a new positive generation here.
        return all(now==old or now[0]==0 for now,old in zip(current,previous,strict=True))

    def recover(self, manifest):
        # Explicit recovery of our own durable V6.2.1 journal only.
        protected_directory(BASE,0)
        journal = BASE/("brain-deploy-"+manifest["source_head"]+".json")
        raw=root_exact_file(journal,1048576,0o600)
        saved=json.loads(raw)
        require(raw==canonical(saved) and saved.get("source_head") == manifest["source_head"]
                and saved.get("manifest_sha256") == digest(canonical(manifest)),
                "RECOVERY_JOURNAL_MISMATCH")
        phase=saved.get("phase")
        rollback_pending={"ROLLBACK_POINTER_INTENT","ROLLBACK_RESTART_INTENT"}
        rollback_finished={"ROLLBACK_READY","ROLLBACK_COMPLETE"}
        forward={"PREPARED","SWITCH_INTENT","CANDIDATE_RESTART_INTENT","CANDIDATE_READY","DEPLOYED"}
        require(phase in forward|rollback_pending|rollback_finished,"RECOVERY_PHASE_UNVERIFIED")
        before = dict(saved["previous"])
        before["link_target"] = Path(before["link_target"])
        before["tunnel"] = tuple(before["tunnel"])
        baseline = saved["baseline"]
        require(set(baseline["tools"]) == OLD
                and baseline.get("live_baseline_observation_sha256") == LIVE_BASELINE_OBSERVATION_SHA256
                and baseline.get("old_contract_sha256") == LIVE_BASELINE_CONTRACT_SHA256
                and all(valid_sha(before.get(k), 64) for k in ("environment_sha256", "sandbox_sha256"))
                and "unit_contracts" in before and valid_sha(before.get("invocation"),32)
                and valid_sha(before.get("tunnel_invocation"),32), "RECOVERY_BASELINE_MISMATCH")
        old=BASE/"releases"/OLD_HEAD
        candidate=BASE/"releases"/manifest["source_head"]
        protected_directory(old,0)
        require(before["link_target"]==old
                and digest(read_fixed_file(old/"yacli",MAX_BINARY,owner=0))==OLD_SHA,
                "RECOVERY_OLD_BINARY_MISMATCH")
        current=BASE/"current"
        require(current.is_symlink() and current.readlink() in (old,candidate)
                and current.resolve(strict=True)==current.readlink(),"ROLLBACK_LINK_CONFLICT")
        switched=current.readlink()==candidate
        switch_proven=bool(saved.get("switch_generation"))
        if switched or switch_proven or phase in {"SWITCH_INTENT","CANDIDATE_RESTART_INTENT","CANDIDATE_READY","DEPLOYED"}:
            protected_directory(candidate,0)
            require(digest(read_fixed_file(candidate/"yacli",MAX_BINARY,owner=0))==manifest["binary_sha256"],
                    "RECOVERY_CANDIDATE_HASH_CHANGED")
            pointer=BASE/("rollback-before-"+manifest["source_head"])
            require(pointer.is_symlink() and pointer.readlink()==old,"ROLLBACK_POINTER_CONFLICT")
        # Never remove a coincidentally identical but foreign drop-in.
        owned=saved.get("dropin_identity")
        if DROPIN.exists() or DROPIN.is_symlink():
            require(root_exact_file(DROPIN,4096,0o644)==DROPIN_BYTES,"MANAGED_DROPIN_CHANGED")
            info=DROPIN.lstat()
            require([info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)]==owned,
                    "MANAGED_DROPIN_IDENTITY_CHANGED")
            self.new_dropin=True
        missing=not self.new_dropin and phase in rollback_pending and owned is not None
        observation=self.inspect_recovery_pair(manifest,before,allow_missing_managed=missing)
        if switched:
            require(switch_proven and phase not in {"PREPARED","ROLLBACK_RESTART_INTENT"}|rollback_finished,
                    "RECOVERY_POINTER_PHASE_CONFLICT")
        elif observation["kind"]!="OLD" or not observation["app_active"] or not observation["tunnel_active"]:
            require(switch_proven and phase in rollback_pending,"RECOVERY_OLD_POINTER_WITHOUT_ROLLBACK_INTENT")
        if phase=="SWITCH_INTENT":
            require(observation["kind"]=="OLD" and observation["pair"]==tuple(map(tuple,saved["switch_generation"])),
                    "RECOVERY_UNOWNED_GENERATION_CHANGED")
        if phase=="ROLLBACK_POINTER_INTENT":
            recorded=saved.get("rollback_generation")
            require(recorded and self.same_or_stopped_pair(observation["pair"],tuple(map(tuple,recorded))),
                    "RECOVERY_ROLLBACK_GENERATION_CHANGED")
        if phase=="ROLLBACK_RESTART_INTENT" and not (
                observation["kind"]=="OLD" and observation["app_active"] and observation["tunnel_active"]):
            recorded=saved.get("restart_generation")
            require(recorded and self.same_or_stopped_pair(observation["pair"],tuple(map(tuple,recorded))),
                    "RECOVERY_UNOWNED_RESTART_GENERATION")
        if phase in {"CANDIDATE_READY","DEPLOYED","ROLLBACK_READY"}:
            generation=saved.get("ready_generation")
            require(generation and observation["pair"]==tuple(map(tuple,generation)),
                    "RECOVERY_READY_GENERATION_CHANGED")
        if phase=="ROLLBACK_COMPLETE":
            generation=saved.get("restored",{}).get("generation")
            require(saved.get("state")=="ROLLED_BACK" and generation
                    and observation["kind"]=="OLD" and observation["app_active"] and observation["tunnel_active"]
                    and observation["pair"]==tuple(map(tuple,generation))
                    and not self.new_dropin and not observation["managed"],
                    "RECOVERY_COMPLETED_ROLLBACK_CHANGED")
        if not switched and phase in forward:
            require(phase in {"PREPARED","SWITCH_INTENT"} and observation["pair"]==self.generations(before),
                    "RECOVERY_UNOWNED_GENERATION_CHANGED")
        self.journal,self.journal_data=journal,saved
        if phase!="ROLLBACK_COMPLETE":
            # Preserve ownership evidence across every further interruption.
            if switched:
                self.checkpoint(phase="ROLLBACK_POINTER_INTENT",rollback_generation=observation["pair"])
                atomic_link(BASE,current,candidate,old)
            elif phase not in rollback_pending|rollback_finished:
                self.checkpoint(phase="ROLLBACK_POINTER_INTENT",rollback_generation=observation["pair"])
            if self.new_dropin:
                self.remove_scope_config()
            elif observation["managed"]:
                # Exact prior owned drop-in was already unlinked, crash before reload.
                require(missing,"RECOVERY_UNKNOWN_LOADED_DROPIN")
                self.command("systemctl","daemon-reload")
            checked=self.inspect_recovery_pair(manifest,before)
            require(checked["pair"]==observation["pair"] or
                    self.journal_data["phase"] in rollback_pending and
                    self.same_or_stopped_pair(checked["pair"],observation["pair"]),
                    "RECOVERY_UNEXPECTED_GENERATION_CHANGE")
            observation=checked
        if observation["kind"]=="OLD" and observation["app_active"] and observation["tunnel_active"]:
            # This includes interrupted-after-restart and completed rollback.
            # Do not restart a verified old process merely because PID is new.
            restored=self.snapshot(OLD_HEAD,OLD_SHA)
            require(self.generations(restored)==observation["pair"],"RECOVERY_PAIR_CHANGED_BEFORE_ACCEPTANCE")
            restarted=False
        else:
            # Only durable owned rollback step plus actual candidate/nonready
            # identity permits one bounded controlled old-app restart.
            require(self.journal_data["phase"] in rollback_pending,
                    "RECOVERY_RESTART_NOT_AUTHORIZED_BY_PHASE")
            require(switch_proven,"RECOVERY_RESTART_WITHOUT_SWITCH_INTENT")
            if self.journal_data["phase"]=="ROLLBACK_RESTART_INTENT":
                recorded=self.journal_data.get("restart_generation")
                require(recorded and self.same_or_stopped_pair(observation["pair"],tuple(map(tuple,recorded))),
                        "RECOVERY_UNOWNED_RESTART_GENERATION")
            restored=self.restart_application(OLD_HEAD,OLD_SHA,before,False,False,
                        recovery_manifest=manifest,recovery_pair=observation["pair"])
            restarted=True
        self.verify_contract(restored,before,False,False)
        require(accept(False,baseline["old_contract_sha256"],self.bearer)==baseline,
                "ROLLBACK_CATALOG_CHANGED")
        require(self.snapshot(OLD_HEAD,OLD_SHA)==restored,"ROLLBACK_CHANGED_AFTER_READY")
        self.restored_evidence={"app_pid":restored["pid"],"tunnel_pid":restored["tunnel"][0],
                   "generation":self.generations(restored),"environment_sha256":restored["environment_sha256"],
                   "sandbox_sha256":restored["sandbox_sha256"],"unit_contracts":restored["unit_contracts"]}
        result={"state":"ROLLED_BACK","recovery":True,"restarted":restarted,
                "export_files_retained":DOWNLOADS.exists() or DOWNLOADS.is_symlink(),
                "scope_cleanup_policy":"retain_published_even_if_empty"}
        if phase!="ROLLBACK_COMPLETE":
            self.record_outcome(result)
        return result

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
                "baseline_acceptance":catalog,
                "retained_scope_adoption_verified":bool(getattr(host,"readopt",False))}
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
    parser.add_argument("--readopt-retained-scope", action="store_true",
                        help="Explicit exact one-time adoption of pinned V6.1 rollback scope")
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
        require(not (args.readopt_retained_scope and args.rollback), "ADOPTION_WITH_ROLLBACK_REFUSED")
        host = BrainHost(supplied_bearer(args.bearer_fd),readopt=args.readopt_retained_scope)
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
