"""Дескрипторная подготовка закрытой области, без root-записи по изменяемому имени."""
import ctypes
import os
from pathlib import Path
import secrets
import stat

from acceptance import require

ROOT_OWNER = 0
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))


def protected_chain(path, final_owners=(0,)):
    """Сохранить FD: не следовать ссылкам даже в предках."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "UNSAFE_SCOPE_PATH")
    fd = os.open("/", DIR_FLAGS)
    try:
        for index, name in enumerate(path.parts[1:]):
            parent = os.fstat(fd)
            child = os.open(name, DIR_FLAGS, dir_fd=fd)
            try:
                info = os.fstat(child)
                final = index == len(path.parts) - 2
                owners = (*final_owners, ROOT_OWNER) if final else (0, ROOT_OWNER)
                require(info.st_uid in owners
                        and (not info.st_mode & 0o022 or not final and info.st_uid == 0
                             and bool(info.st_mode & stat.S_ISVTX))
                        and parent.st_uid in (0, ROOT_OWNER)
                        and (not parent.st_mode & 0o022
                             or parent.st_uid == 0 and bool(parent.st_mode & stat.S_ISVTX)),
                        "UNSAFE_SCOPE_ANCESTOR")
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_dir(parent, name):
    return os.open(name, DIR_FLAGS, dir_fd=parent)


def mount_id(fd):
    # Same-device bind mounts have a different Linux mount ID.
    with open(f"/proc/self/fdinfo/{fd}", "r", encoding="ascii") as info:
        values = [line.split()[1] for line in info if line.startswith("mnt_id:")]
    require(len(values) == 1 and values[0].isdigit(), "SCOPE_MOUNT_ID_UNAVAILABLE")
    return int(values[0])


def exact_named(parent, name, fd):
    # Never follow a replacement symlink. Identity comparison is observation,
    # not authority to chmod/remove any object reached by a mutable pathname.
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    require(stat.S_ISDIR(info.st_mode) and identity(info) == identity(os.fstat(fd)),
            "SCOPE_DIRECTORY_REPLACED")


def exact_path(path, fd, owners):
    actual = protected_chain(path, owners)
    try:
        require(identity(os.fstat(actual)) == identity(os.fstat(fd)),
                "SCOPE_ANCESTOR_REPLACED")
    finally:
        os.close(actual)


def publish_no_replace(source_fd, name, dest_fd, dest):
    # Linux renameat2(RENAME_NOREPLACE) is atomic even if service UID changes
    # entries in the target directory. No check-then-rename fallback.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    require(rename is not None, "RENAME_NOREPLACE_UNAVAILABLE")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(source_fd, os.fsencode(name), dest_fd, os.fsencode(dest), 1):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def unnamed_write_probe(fd, uid, gid):
    """Только новый корень: реальная запись от UID/GID службы, без имени/остатка."""
    # fd получен из /proc/PID/root того самого mount namespace.
    require(hasattr(os, "O_TMPFILE"), "UNNAMED_SCOPE_PROBE_UNAVAILABLE")
    pid = os.fork()
    if pid == 0:
        try:
            if os.geteuid() == 0:
                os.setgroups([])
                os.setgid(gid)
                os.setuid(uid)
            require(os.geteuid() == uid and os.getegid() == gid, "SCOPE_PROBE_IDENTITY")
            probe = os.open(".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=fd)
            try:
                info = os.fstat(probe)
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 0
                        and info.st_uid == uid and info.st_gid == gid,
                        "SCOPE_PROBE_NOT_PRIVATE")
                require(os.write(probe, b"yacli-scope-probe") == 17, "SCOPE_PROBE_WRITE")
                os.fsync(probe)
            finally:
                os.close(probe)
            os._exit(0)
        except BaseException:
            os._exit(1)
    import signal
    import time
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        got, status = os.waitpid(pid, os.WNOHANG)
        if got == pid:
            require(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0,
                    "SERVICE_SCOPE_NOT_WRITABLE")
            return
        time.sleep(.025)
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    require(False, "SERVICE_SCOPE_PROBE_TIMEOUT")


class ExportScope:
    def __init__(self, state, uid, gid):
        self.state = Path(state)
        self.uid, self.gid = uid, gid
        self.fds = {}
        self.stage_name = None
        self.published = False
        self.adopted = False
        self.adoption_identity = None
        self.capture("parent", protected_chain(self.state.parent))
        try:
            self.capture("state", open_dir(self.fds["parent"], self.state.name))
            info = os.fstat(self.fds["state"])
            require(info.st_uid in (0, uid) and not info.st_mode & 0o022,
                    "UNSAFE_STATE_DIRECTORY")
            self.state_identity = identity(info)
            self.check_state()
        except BaseException:
            self.close()
            raise

    def capture(self, name, fd):
        self.fds[name] = fd
        return fd

    def check_state(self):
        parent, state = self.fds["parent"], self.fds["state"]
        exact_path(self.state.parent, parent, (0,))
        exact_named(parent, self.state.name, state)
        require(identity(os.fstat(state)) == self.state_identity, "STATE_IDENTITY_CHANGED")

    def private(self, fd):
        # Only the same opened inode in root-private staging. Never path chmod/chown.
        os.fchown(fd, self.uid, self.gid)
        os.fchmod(fd, 0o700)
        info = os.fstat(fd)
        require((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) ==
                (self.uid, self.gid, 0o700), "SCOPE_OWNERSHIP_CHANGED")
        os.fsync(fd)

    def adopt(self, expected):
        # This is read-only adoption of exactly two existing private directories.
        # Neither creation nor privilege-bearing mutation is permitted here.
        self.check_state()
        require(set(expected) == {"state", "downloads", "export"}
                and tuple(expected["state"]) == self.state_identity,
                "ADOPTION_STATE_IDENTITY_CHANGED")
        down = self.capture("downloads", open_dir(self.fds["state"], "downloads"))
        self.capture("export", open_dir(down, "disk-export"))
        self.adoption_identity = {name: tuple(value) for name, value in expected.items()}
        self.adopted = True
        self.published = True
        self.verify()

    def verify_adoption(self):
        actual = {name: identity(os.fstat(self.fds[name]))
                  for name in ("state", "downloads", "export")}
        require(actual == self.adoption_identity, "ADOPTION_SCOPE_IDENTITY_CHANGED")
        require(len({mount_id(self.fds[name]) for name in actual}) == 1
                and len({value[0] for value in actual.values()}) == 1,
                "ADOPTION_FOREIGN_MOUNT")
        require(os.listdir(self.fds["downloads"]) == ["disk-export"]
                and not os.listdir(self.fds["export"]), "ADOPTION_SCOPE_NOT_EMPTY")

    def prepare(self):
        require(not self.adopted, "ADOPTION_MUTATION_REFUSED")
        self.check_state()
        parent = self.fds["parent"]
        name = ".yacli-export-" + secrets.token_hex(16)
        os.mkdir(name, 0o700, dir_fd=parent)
        self.stage_name = name
        stage = self.capture("stage", open_dir(parent, name))
        info = os.fstat(stage)
        require(info.st_uid == ROOT_OWNER and stat.S_IMODE(info.st_mode) == 0o700,
                "UNSAFE_SCOPE_STAGING")
        os.mkdir("downloads", 0o700, dir_fd=stage)
        down = self.capture("downloads", open_dir(stage, "downloads"))
        os.mkdir("disk-export", 0o700, dir_fd=down)
        export = self.capture("export", open_dir(down, "disk-export"))
        self.private(export)
        self.private(down)
        self.check_state()
        exact_named(stage, "downloads", down)
        exact_named(down, "disk-export", export)
        os.fsync(stage)
        # Atomic publication into the service-owned directory, never overwrite.
        publish_no_replace(stage, "downloads", self.fds["state"], "downloads")
        self.published = True
        os.fsync(self.fds["state"])
        os.fsync(stage)
        self.verify()

    def verify(self):
        require(self.published, "SCOPE_NOT_PUBLISHED")
        self.check_state()
        down, export = self.fds["downloads"], self.fds["export"]
        exact_named(self.fds["state"], "downloads", down)
        exact_named(down, "disk-export", export)
        for fd in (down, export):
            info = os.fstat(fd)
            require((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) ==
                    (self.uid, self.gid, 0o700), "SCOPE_OWNERSHIP_CHANGED")
        if self.adopted:
            self.verify_adoption()

    def evidence(self):
        self.verify()
        return {name: identity(os.fstat(self.fds[name]))
                for name in ("state", "downloads", "export")}

    def retained(self):
        # Even if publication failed because a foreign entry raced us, record
        # that the scope name is occupied and leave it untouched.
        if self.published:
            return True
        try:
            os.stat("downloads", dir_fd=self.fds["state"], follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def check_service_mount(self, pid):
        self.verify()
        # /proc/PID/root is the intentional kernel magic link into the *running*
        # service mount namespace. Remaining components must be real directories.
        fd = os.open("/proc/" + str(pid) + "/root",
                     os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            path_parts = (*self.state.parts[1:], "downloads", "disk-export")
            service_mounts = []
            for index,name in enumerate(path_parts):
                child = open_dir(fd, name)
                os.close(fd)
                fd = child
                if self.adopted and index >= len(path_parts)-3:
                    key = ("state","downloads","export")[index-(len(path_parts)-3)]
                    require(identity(os.fstat(fd)) == self.adoption_identity[key],
                            "ADOPTION_SERVICE_SCOPE_CHANGED")
                    service_mounts.append(mount_id(fd))
            require(not self.adopted or len(set(service_mounts)) == 1, "ADOPTION_SERVICE_FOREIGN_MOUNT")
            require(identity(os.fstat(fd)) == identity(os.fstat(self.fds["export"]))
                    and not os.fstatvfs(fd).f_flag & os.ST_RDONLY,
                    "SERVICE_SCOPE_MOUNT_CHANGED")
            unnamed_write_probe(fd, self.uid, self.gid)
        finally:
            os.close(fd)
        self.verify()

    def cleanup_staging(self):
        # Cleanup allowed only while parent/stage still root-protected and exact.
        # Once the scope is published, never delete from service-owned STATE:
        # compare/rmdir is not atomic there. Retain even empty directories.
        parent = self.fds.get("parent")
        stage = self.fds.get("stage")
        if parent is None or stage is None:
            return
        exact_path(self.state.parent, parent, (0,))
        exact_named(parent, self.stage_name, stage)
        require(os.fstat(stage).st_uid == ROOT_OWNER
                and stat.S_IMODE(os.fstat(stage).st_mode) == 0o700, "SCOPE_STAGING_CHANGED")
        if not self.published and "downloads" in self.fds:
            down = self.fds["downloads"]
            exact_named(stage, "downloads", down)
            if "export" in self.fds:
                exact_named(down, "disk-export", self.fds["export"])
                os.rmdir("disk-export", dir_fd=down)
            os.rmdir("downloads", dir_fd=stage)
        os.rmdir(self.stage_name, dir_fd=parent)
        os.fsync(parent)
        self.stage_name = None

    def close(self):
        for fd in reversed(list(self.fds.values())):
            os.close(fd)
        self.fds.clear()
