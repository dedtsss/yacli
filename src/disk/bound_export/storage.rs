//! Дескрипторы каталогов закреплены на всё время операции. Служебные файлы
//! доступны только владельцу процесса, а публикация никогда не заменяет цель.
use super::{Digest, Result, Sha256, Value, YacliError, invalid, json};
use rustix::{fd::OwnedFd, fs::*, io::Errno};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::time::Instant;

const STATE: &str = ".yacli-export-state";
const EXPORT: &str = "disk-export";
const GIB: u64 = 1024 * 1024 * 1024;

impl From<Errno> for YacliError {
    fn from(value: Errno) -> Self {
        std::io::Error::from(value).into()
    }
}

fn directory(parent: &OwnedFd, name: &std::ffi::OsStr) -> Result<OwnedFd> {
    Ok(openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

fn private_dir(fd: &OwnedFd) -> Result<()> {
    let st = fstat(fd)?;
    if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o077 != 0 {
        return Err(invalid(
            "Каталог экспорта должен быть закрытым и принадлежать пользователю службы",
        ));
    }
    Ok(())
}

pub(super) struct Destination {
    root: OwnedFd,
    parent: OwnedFd,
    root_path: std::path::PathBuf,
    locked: bool,
    name: OsString,
    pub path: String,
}

fn limit(env: &str, default: u64) -> Result<u64> {
    match std::env::var(env) {
        Ok(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| invalid("Лимит экспорта должен быть положительным целым числом")),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(_) => Err(invalid("Неверное значение лимита экспорта")),
    }
}

fn used_bytes(fd: &OwnedFd, device: u64, budget: &mut usize, depth: usize) -> Result<u64> {
    if depth > 64 {
        return Err(invalid("Слишком глубокий каталог для проверки квоты"));
    }
    let mut total = 0u64;
    for entry in Dir::read_from(fd)? {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| invalid("Слишком много объектов для проверки квоты"))?;
        let stat = statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if stat.st_dev != device {
            return Err(invalid("Вложенное подключение диска не поддерживается"));
        }
        let bytes = match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => {
                u64::try_from(stat.st_size).map_err(|_| invalid("Неизвестный размер файла"))?
            }
            FileType::Directory => {
                let child = openat(
                    fd,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                used_bytes(&child, device, budget, depth + 1)?
            }
            _ => 0,
        };
        total = total.saturating_add(bytes);
    }
    Ok(total)
}

fn trusted(st: &Stat) -> bool {
    st.st_uid == 0 || st.st_uid == rustix::process::geteuid().as_raw()
}
fn protected_chain(path: &Path) -> Result<OwnedFd> {
    let mut fd = open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    for component in path.components() {
        let name = match component {
            Component::RootDir => continue,
            Component::Normal(name) => name,
            _ => return Err(invalid("Недопустимый предок каталога")),
        };
        let parent = fstat(&fd)?;
        let child = directory(&fd, name)?;
        let child_stat = fstat(&child)?;
        // В sticky-каталоге посторонний не может заменить имя каталога,
        // принадлежащее серверу/root. Без sticky запись посторонних запрещена.
        if !trusted(&parent)
            || !trusted(&child_stat)
            || (parent.st_mode & 0o022 != 0 && parent.st_mode & 0o1000 == 0)
        {
            return Err(invalid("Небезопасный предок каталога экспорта"));
        }
        fd = child;
    }
    Ok(fd)
}
// Старый экспорт Mail принимает только имя в attachment-root. Новый
// каталог не должен пересекаться ни с ним, ни с источниками загрузки,
// чтобы их существующие разрешения не распространялись на временные копии.
fn disjoint_legacy_roots(export: &Path) -> Result<()> {
    for variable in ["YACLI_DEVCAT_ATTACHMENT_ROOT", "YACLI_DEVCAT_UPLOAD_ROOTS"] {
        let value = match std::env::var(variable) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => continue,
            Err(_) => return Err(invalid("Не подтверждён существующий корень файлов")),
        };
        let roots: Vec<_> = if variable == "YACLI_DEVCAT_ATTACHMENT_ROOT" {
            vec![value.as_str()]
        } else {
            value.split(',').map(str::trim).collect()
        };
        for root in roots.into_iter().filter(|root| !root.is_empty()) {
            let other = Path::new(root).canonicalize()?;
            if export.starts_with(&other) || other.starts_with(export) {
                return Err(invalid(
                    "Выделенный каталог Диска пересекается с существующим корнем файлов",
                ));
            }
        }
    }
    Ok(())
}

fn inode(fd: &OwnedFd) -> Result<(u64, u64)> {
    let st = fstat(fd)?;
    Ok((st.st_dev, st.st_ino))
}

impl Destination {
    pub fn open(path: &str, status: bool) -> Result<Self> {
        let out = Path::new(path);
        if !out.is_absolute()
            || path.ends_with('/')
            || path.split('/').any(|p| matches!(p, "." | ".." | STATE))
            || path.chars().any(char::is_control)
            || path.contains("//")
        {
            return Err(invalid(
                "Требуется абсолютный путь без ссылок и служебных компонентов",
            ));
        }
        let configured = std::env::var("YACLI_DEVCAT_DISK_EXPORT_ROOT")
            .map_err(|_| invalid("Не настроен каталог экспорта"))?;
        let root_path = Path::new(&configured).to_owned();
        if !root_path.is_absolute()
            || root_path.file_name().is_none_or(|name| name != EXPORT)
            || !out.starts_with(&root_path)
        {
            return Err(YacliError::Auth(
                "Путь должен находиться в выделенном каталоге disk-export".into(),
            ));
        }
        let root = protected_chain(&root_path)?;
        private_dir(&root)?;
        disjoint_legacy_roots(&root_path)?;
        let locked = match flock(&root, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => true,
            Err(Errno::WOULDBLOCK) if status => false,
            Err(_) => return Err(invalid("Каталог экспорта занят или блокировки недоступны")),
        };
        let rel = out
            .strip_prefix(&root_path)
            .map_err(|_| invalid("Неверный путь сохранения"))?;
        // Дубликат разделяет flock с root: не допустить его наследования
        // дочерним процессом получения секрета даже при конкурентном запуске.
        let mut parent = rustix::io::fcntl_dupfd_cloexec(&root, 0)?;
        for c in rel
            .parent()
            .ok_or_else(|| invalid("Укажите файл внутри каталога экспорта"))?
            .components()
        {
            let Component::Normal(part) = c else {
                return Err(invalid("Недопустимый путь"));
            };
            parent = directory(&parent, part)?;
            private_dir(&parent)?;
        }
        if fstat(&parent)?.st_dev != fstat(&root)?.st_dev {
            return Err(invalid("Назначение на другом диске"));
        }
        let name = rel
            .file_name()
            .ok_or_else(|| invalid("Укажите имя файла"))?
            .to_owned();
        match statat(&parent, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) if !status => return Err(YacliError::OutputExists(path.into())),
            Ok(_) => {}
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(Self {
            root,
            parent,
            root_path,
            locked,
            name,
            path: path.into(),
        })
    }

    pub fn inodes(&self) -> Result<((u64, u64), (u64, u64))> {
        Ok((inode(&self.root)?, inode(&self.parent)?))
    }

    pub fn revalidate(&self) -> Result<()> {
        let root = protected_chain(&self.root_path)?;
        private_dir(&root)?;
        let parent = protected_chain(
            Path::new(&self.path)
                .parent()
                .ok_or_else(|| invalid("Нет родителя файла"))?,
        )?;
        private_dir(&parent)?;
        if self.inodes()? != (inode(&root)?, inode(&parent)?) {
            return Err(invalid(
                "Каталог назначения был перемещён; проверьте состояние",
            ));
        }
        Ok(())
    }

    pub fn status(&self, key: &str, size: u64, deadline: Instant) -> Result<Value> {
        super::remaining(deadline)?;
        self.revalidate()?;
        let unknown = || json!({"status":"unknown"});
        let Some(state) = self.state(false)? else {
            return Ok(unknown());
        };
        if !check_marker(&state, key)? {
            return Ok(unknown());
        }
        let part = existing(&state, &format!("{key}.part"), false)?;
        if !self.locked {
            if let Some(part) = part {
                if flock(&part, FlockOperation::NonBlockingLockExclusive) == Err(Errno::WOULDBLOCK)
                {
                    return Ok(json!({"status":"in_progress"}));
                }
            }
            return Ok(unknown());
        }
        let final_file = existing_path(&self.parent, &self.name, false);
        if let Ok(Some(mut file)) = final_file {
            if part.is_some() {
                return Ok(unknown());
            }
            let Some(receipt) = receipt(&state, key)? else {
                return Ok(unknown());
            };
            let metadata = file.metadata()?;
            if !receipt.matches(&metadata, size, key) {
                return Ok(unknown());
            }
            let mut sha = Sha256::new();
            let mut len = 0u64;
            let mut buf = [0; 65536];
            loop {
                super::remaining(deadline)?;
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                len += n as u64;
                if len > size {
                    return Ok(unknown());
                }
                sha.update(&buf[..n]);
            }
            if len != size || format!("{:x}", sha.finalize()) != receipt.sha256 {
                return Ok(unknown());
            }
            self.revalidate()?;
            super::remaining(deadline)?;
            // Сверяем также имя готового файла после чтения.
            let st = statat(&self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW)?;
            if (st.st_dev, st.st_ino) != (receipt.device, receipt.inode) {
                return Ok(unknown());
            }
            return Ok(json!({"status":"ready","sha256":receipt.sha256,"bytes_written":size}));
        }
        if final_file.is_err() {
            return Ok(unknown());
        }
        if let Some(done) = receipt(&state, key)? {
            if !part
                .as_ref()
                .and_then(|f| f.metadata().ok())
                .is_some_and(|m| done.matches(&m, size, key))
            {
                return Ok(unknown());
            }
        }
        match part {
            Some(part) if part.metadata()?.len() <= size => {
                Ok(json!({"status":"partial","bytes_written":part.metadata()?.len()}))
            }
            Some(_) => Ok(unknown()),
            None => Ok(unknown()),
        }
    }

    fn state(&self, create: bool) -> Result<Option<OwnedFd>> {
        if create {
            match mkdirat(&self.root, STATE, Mode::RWXU) {
                Ok(()) => fsync(&self.root)?,
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        match openat(
            &self.root,
            STATE,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                private_dir(&fd)?;
                Ok(Some(fd))
            }
            Err(Errno::NOENT) if !create => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn check_budget(&self, key: &str, size: u64) -> Result<()> {
        let max = limit("YACLI_DEVCAT_EXPORT_MAX_BYTES", 8 * GIB)?;
        let quota = limit("YACLI_DEVCAT_EXPORT_QUOTA_BYTES", 16 * GIB)?;
        if size > max {
            return Err(invalid("Файл превышает лимит экспорта"));
        }
        let (offset, marker) = if let Some(state) = self.state(false)? {
            let marker = check_marker(&state, key)?;
            let part = existing(&state, &format!("{key}.part"), false)?;
            validate_receipt_for_resume(&state, key, size, marker, part.as_ref())?;
            if part.is_some() && !marker {
                return Err(invalid("Не подтверждён владелец временной копии"));
            }
            (
                part.map(|f| f.metadata().map(|m| m.len()))
                    .transpose()?
                    .unwrap_or(0),
                marker,
            )
        } else {
            (0, false)
        };
        let need = size
            .checked_sub(offset)
            .ok_or_else(|| invalid("Временная копия слишком велика"))?
            .saturating_add(if marker { 1024 } else { 1088 });
        if used_bytes(&self.root, fstat(&self.root)?.st_dev, &mut 100_000, 0)?.saturating_add(need)
            > quota
        {
            return Err(invalid("Недостаточно квоты в каталоге экспорта"));
        }
        self.check_space(need)
    }

    pub fn check_space(&self, need: u64) -> Result<()> {
        let reserve = limit("YACLI_DEVCAT_EXPORT_RESERVE_BYTES", 256 * 1024 * 1024)?;
        let v = fstatvfs(&self.root)?;
        if v.f_bavail.saturating_mul(v.f_frsize) < need.saturating_add(reserve) {
            return Err(invalid("Недостаточно свободного места с учётом резерва"));
        }
        Ok(())
    }

    pub fn stage(&self, key: &str, size: u64) -> Result<Staging> {
        let state = self
            .state(true)?
            .ok_or_else(|| invalid("Нет служебного каталога"))?;
        let part = format!("{key}.part");
        let marker = format!("{key}.id");
        let existing_part = existing(&state, &part, true)?;
        let marker_exists = check_marker(&state, key)?;
        validate_receipt_for_resume(&state, key, size, marker_exists, existing_part.as_ref())?;
        if !marker_exists {
            if existing_part.is_some() {
                return Err(invalid("Не подтверждён владелец временной копии"));
            }
            write_atomic(&state, &marker, key.as_bytes())?;
        }
        let file = match existing_part {
            Some(f) => f,
            None => create(&state, &part)?,
        };
        flock(&file, FlockOperation::NonBlockingLockExclusive)?;
        fsync(&state)?;
        Ok(Staging {
            state,
            file,
            part,
            marker,
        })
    }
}

fn existing(state: &OwnedFd, name: &str, write: bool) -> Result<Option<File>> {
    existing_path(state, std::ffi::OsStr::new(name), write)
}
fn existing_path(state: &OwnedFd, name: &std::ffi::OsStr, write: bool) -> Result<Option<File>> {
    let flags = if write { OFlags::RDWR } else { OFlags::RDONLY };
    match openat(
        state,
        name,
        flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
        Ok(fd) => {
            let file = File::from(fd);
            let meta = file.metadata()?;
            if !meta.is_file()
                || meta.uid() != rustix::process::geteuid().as_raw()
                || meta.mode() & 0o777 != 0o600
                || meta.nlink() != 1
            {
                return Err(invalid(
                    "Недопустимый тип, владелец или права служебного файла",
                ));
            }
            Ok(Some(file))
        }
    }
}

fn create(state: &OwnedFd, name: &str) -> Result<File> {
    Ok(File::from(openat(
        state,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )?))
}

// Незавершённая метка никогда не становится основанием для продолжения.
fn write_atomic(state: &OwnedFd, name: &str, bytes: &[u8]) -> Result<()> {
    let temp = format!("tmp-{:032x}", rand::random::<u128>());
    let mut f = create(state, &temp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    renameat_with(state, &temp, state, name, RenameFlags::NOREPLACE)?;
    fsync(state)?;
    Ok(())
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Receipt {
    key: String,
    sha256: String,
    size: u64,
    device: u64,
    inode: u64,
}
impl Receipt {
    fn matches(&self, m: &std::fs::Metadata, size: u64, key: &str) -> bool {
        self.key == key
            && self.size == size
            && m.len() == size
            && self.device == m.dev()
            && self.inode == m.ino()
    }
}
fn receipt(state: &OwnedFd, key: &str) -> Result<Option<Receipt>> {
    let Some(f) = existing(state, &format!("{key}.done"), false)? else {
        return Ok(None);
    };
    let mut bytes = vec![];
    f.take(1025).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 {
        return Err(invalid("Недопустимая квитанция"));
    }
    Ok(Some(
        serde_json::from_slice(&bytes).map_err(|_| invalid("Недопустимая квитанция"))?,
    ))
}

// Если прежняя квитанция есть, повтор разрешён только для той же полной
// временной копии. Потерянная часть/публикация требуют оператора, не скачивания.
fn validate_receipt_for_resume(
    state: &OwnedFd,
    key: &str,
    size: u64,
    marker: bool,
    part: Option<&File>,
) -> Result<()> {
    if let Some(done) = receipt(state, key)? {
        let same = part
            .map(File::metadata)
            .transpose()?
            .is_some_and(|m| done.matches(&m, size, key));
        if !marker || !same {
            return Err(invalid(
                "Прежняя квитанция без соответствующей временной копии; необходима ручная сверка без повтора",
            ));
        }
    }
    Ok(())
}

fn check_marker(state: &OwnedFd, key: &str) -> Result<bool> {
    let Some(f) = existing(state, &format!("{key}.id"), false)? else {
        return Ok(false);
    };
    let mut bytes = vec![];
    f.take(65).read_to_end(&mut bytes)?;
    if bytes != key.as_bytes() {
        return Err(invalid("Служебная запись не соответствует версии файла"));
    }
    Ok(true)
}

pub(super) struct Staging {
    state: OwnedFd,
    pub file: File,
    part: String,
    marker: String,
}

impl Staging {
    pub fn discard(self) -> Result<()> {
        unlinkat(&self.state, self.part, AtFlags::empty())?;
        unlinkat(&self.state, self.marker, AtFlags::empty())?;
        fsync(&self.state)?;
        Ok(())
    }

    pub fn publish(
        self,
        dest: &Destination,
        key: &str,
        sha256: &str,
        size: u64,
        deadline: Instant,
    ) -> Result<()> {
        super::remaining(deadline)?;
        self.file.sync_all()?;
        dest.revalidate()?;
        let m = self.file.metadata()?;
        let expected = Receipt {
            key: key.into(),
            sha256: sha256.into(),
            size,
            device: m.dev(),
            inode: m.ino(),
        };
        match receipt(&self.state, key)? {
            Some(old) if old == expected => {}
            Some(_) => return Err(invalid("Квитанция относится к иному файлу")),
            None => write_atomic(
                &self.state,
                &format!("{key}.done"),
                &serde_json::to_vec(&expected).map_err(|_| invalid("Ошибка квитанции"))?,
            )?,
        }
        dest.revalidate()?;
        super::remaining(deadline)?;
        renameat_with(
            &self.state,
            self.part,
            &dest.parent,
            &dest.name,
            RenameFlags::NOREPLACE,
        )?;
        // Квитанция зафиксирована до публикации и проверяема даже после потери ответа.
        let finish = || -> Result<()> {
            fsync(&dest.parent)?;
            fsync(&self.state)?;
            dest.revalidate()
        };
        finish().map_err(|_| YacliError::Io("Файл мог быть опубликован, но путь или синхронизация не подтверждены; проверьте состояние без повтора".into()))
    }
}
