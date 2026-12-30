//! Потоковая выдача личного файла через DevCat: версия входит в предварительную
//! проверку, а файл становится видимым только после повторной сверки с Диском.
mod storage;

use super::*;
use md5::Md5;
use reqwest::Response;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Seek, SeekFrom};
use std::sync::OnceLock;
use storage::Destination;

fn invalid(message: &str) -> YacliError {
    YacliError::Validation(message.into())
}

#[derive(Serialize, PartialEq, Eq)]
struct Identity {
    owner_uid: String,
    revision: u64,
    size: u64,
    md5: String,
}

// Разрушение обычного Tokio runtime ожидает даже уже запущенные блокирующие
// системные операции (например DNS). После отмены HTTP они не должны удерживать
// RPC и файловую блокировку. Фоновые сетевые задачи не получают файловых дескрипторов.
struct DeadlineRuntime(Option<tokio::runtime::Runtime>);
impl DeadlineRuntime {
    fn new() -> Result<Self> {
        Ok(Self(Some(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
        )))
    }
    fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        self.0
            .as_ref()
            .expect("runtime существует до Drop")
            .block_on(future)
    }
}
impl Drop for DeadlineRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

struct Source {
    base: String,
    token: String,
    path: String,
    client: reqwest::Client,
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|v| !v.is_zero())
        .ok_or_else(|| invalid("Истёк общий срок скачивания"))
}

async fn json_response<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
    deadline: Instant,
) -> Result<T> {
    // Один срок на соединение, заголовки и всё тело JSON, а не новый срок на каждый read.
    let budget = remaining(deadline)?.min(Duration::from_secs(20));
    tokio::time::timeout(budget, async {
        let mut resp = request
            .send()
            .await
            .map_err(|_| YacliError::Network("Не получен ответ Диска".into()))?;
        if resp.status() != StatusCode::OK {
            return Err(YacliError::Api(format!(
                "Диск вернул HTTP {}",
                resp.status().as_u16()
            )));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| YacliError::Network("Неполный ответ Диска".into()))?
        {
            if bytes.len().saturating_add(chunk.len()) > 65536 {
                return Err(invalid("Слишком большой служебный ответ Диска"));
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| invalid("Недопустимый служебный ответ Диска"))
    })
    .await
    .map_err(|_| YacliError::Network("Истёк срок служебного запроса Диска".into()))?
}

// Перечень официальных адресов: https://yandex.ru/support/yandex-360/business/admin/ru/network-settings
fn clean_origin(url: &Url) -> bool {
    url.username().is_empty() && url.password().is_none() && url.fragment().is_none()
}
fn synthetic(url: &Url) -> bool {
    std::env::var("YACLI_DEVCAT_EXPORT_SYNTHETIC").as_deref() == Ok("1")
        && clean_origin(url)
        && url.scheme() == "http"
        && matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
}
fn api_origin(raw: &str) -> Result<String> {
    let url = Url::parse(raw).map_err(|_| invalid("Недопустимый адрес API Диска"))?;
    let allowed = if std::env::var("YACLI_DEVCAT_EXPORT_SYNTHETIC").as_deref() == Ok("1") {
        synthetic(&url)
    } else {
        url.scheme() == "https"
            && url.port_or_known_default() == Some(443)
            && matches!(
                url.host_str(),
                Some("cloud-api.yandex.net" | "cloud-api.yandex.ru")
            )
    };
    if !clean_origin(&url) || url.query().is_some() || url.path() != "/" || !allowed {
        return Err(invalid("Адрес API Диска не входит в допустимый список"));
    }
    Ok(url.origin().ascii_serialization())
}
fn transfer_origin(url: &Url, base: &Url) -> bool {
    if !clean_origin(url) {
        return false;
    }
    if synthetic(base) {
        return synthetic(url) && url.origin() == base.origin();
    }
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.host_str().is_some_and(|host| {
            matches!(
                host,
                "downloader.disk.yandex.net" | "downloader.disk.yandex.ru"
            ) || host
                .strip_suffix(".storage.yandex.net")
                .is_some_and(|prefix| {
                    !prefix.is_empty()
                        && prefix.split('.').all(|label| {
                            !label.is_empty()
                                && label
                                    .bytes()
                                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                        })
                })
        })
}
fn deadline_secs(name: &str, default: u64) -> Result<Duration> {
    match std::env::var(name) {
        Ok(v) => v
            .parse::<u64>()
            .ok()
            .filter(|v| *v > 0 && *v <= 86400)
            .map(Duration::from_secs)
            .ok_or_else(|| invalid("Недопустимый срок скачивания")),
        Err(std::env::VarError::NotPresent) => Ok(Duration::from_secs(default)),
        Err(_) => Err(invalid("Недопустимый срок скачивания")),
    }
}

impl Source {
    async fn identity(&self, deadline: Instant) -> Result<Identity> {
        let endpoint = disk_resources_endpoint(&self.base)?;
        let resource: RawDiskResource = json_response(
            self.client
                .get(endpoint)
                .header("Authorization", format!("OAuth {}", self.token))
                .query(&[
                    ("path", self.path.as_str()),
                    ("limit", "1"),
                    ("offset", "0"),
                    ("fields", "name,path,type,revision,size,md5"),
                ]),
            deadline,
        )
        .await?;
        if resource.path != self.path || resource.resource_type != "file" {
            return Err(invalid("Ответ Диска не соответствует запрошенному файлу"));
        }
        let md5 = resource
            .md5
            .filter(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| invalid("У Диска нет корректной MD5 файла"))?
            .to_ascii_lowercase();
        let owner: RawDiskInfo = json_response(
            self.client
                .get(disk_info_endpoint(&self.base)?)
                .header("Authorization", format!("OAuth {}", self.token)),
            deadline,
        )
        .await?;
        let owner_uid = owner
            .user
            .and_then(|u| u.uid)
            .filter(|id| !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| invalid("Владелец Диска не подтверждён"))?;
        Ok(Identity {
            owner_uid,
            revision: resource
                .revision
                .ok_or_else(|| invalid("Неизвестна версия файла"))?,
            size: resource
                .size
                .ok_or_else(|| invalid("Неизвестен размер файла"))?,
            md5,
        })
    }

    async fn ticket(&self, deadline: Instant) -> Result<Url> {
        let ticket: RawDownloadTicket = json_response(
            self.client
                .get(disk_download_endpoint(&self.base)?)
                .header("Authorization", format!("OAuth {}", self.token))
                .query(&[("path", &self.path)]),
            deadline,
        )
        .await?;
        let url = Url::parse(&ticket.href).map_err(|_| invalid("Некорректная ссылка Диска"))?;
        let base = Url::parse(&self.base).map_err(|_| invalid("Некорректный адрес Диска"))?;
        if !ticket.method.eq_ignore_ascii_case("GET") || !transfer_origin(&url, &base) {
            return Err(invalid("Недопустимый билет на скачивание"));
        }
        Ok(url)
    }

    async fn body(&self, url: Url, offset: u64, size: u64, deadline: Instant) -> Result<Response> {
        let base = Url::parse(&self.base).map_err(|_| invalid("Некорректный адрес Диска"))?;
        let fixture = synthetic(&base);
        let client = reqwest::Client::builder()
            .https_only(!fixture)
            .no_proxy()
            .referer(false)
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                if attempt.previous().len() >= 5 || !transfer_origin(attempt.url(), &base) {
                    attempt.error("Редирект за пределы допустимых адресов")
                } else {
                    attempt.follow()
                }
            }))
            .timeout(remaining(deadline)?)
            .read_timeout(deadline_secs("YACLI_DEVCAT_EXPORT_IDLE_SECS", 60)?)
            .connect_timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| invalid("Не удалось создать клиент скачивания"))?;
        let mut get = client.get(url).header("Accept-Encoding", "identity");
        if offset != 0 {
            get = get.header("Range", format!("bytes={offset}-"));
        }
        let response = get
            .timeout(remaining(deadline)?)
            .send()
            .await
            .map_err(|_| YacliError::Network("Не удалось получить тело файла".into()))?;
        let status = response.status();
        let header = |name: &'static str| -> Result<Option<&str>> {
            let mut values = response.headers().get_all(name).iter();
            let first = values
                .next()
                .map(|v| {
                    v.to_str()
                        .map_err(|_| invalid("Недопустимый заголовок передачи"))
                })
                .transpose()?;
            if values.next().is_some() {
                return Err(invalid("Неоднозначный заголовок передачи"));
            }
            Ok(first)
        };
        if header("content-encoding")?.is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
            || header("transfer-encoding")?.is_some()
            || !match (offset, status) {
                (0, StatusCode::OK) => header("content-range")?.is_none(),
                (1.., StatusCode::PARTIAL_CONTENT) if offset < size => {
                    header("content-range")?
                        == Some(format!("bytes {offset}-{}/{}", size - 1, size).as_str())
                }
                _ => false,
            }
            || header("content-length")?.and_then(|v| {
                (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| v.parse::<u64>().ok())
                    .flatten()
            }) != Some(size - offset)
        {
            return Err(YacliError::Integrity(format!(
                "HTTP {}: длина или диапазон файла не подтверждены",
                status.as_u16()
            )));
        }
        Ok(response)
    }
}

pub(crate) struct Export {
    dest: Destination,
    source: Source,
    identity: Identity,
    account: String,
    key: String,
    start: Instant,
    deadline: Instant,
    runtime: DeadlineRuntime,
    expected_matches: bool,
}

impl Export {
    pub(crate) fn prepare(args: &mut Value, status: bool) -> Result<Self> {
        let start = Instant::now();
        let deadline = start + deadline_secs("YACLI_DEVCAT_EXPORT_TOTAL_SECS", 7200)?;
        let obj = args
            .as_object()
            .ok_or_else(|| invalid("Ожидался объект параметров"))?;
        if obj.keys().any(|k| {
            !matches!(
                k.as_str(),
                "account"
                    | "path"
                    | "output_path"
                    | "force"
                    | "dry_run"
                    | "review_sha256"
                    | "expected_revision"
                    | "expected_size"
                    | "expected_md5"
            )
        }) || obj.get("force").is_some_and(|v| v.as_bool() != Some(false))
            || obj.get("dry_run").is_some_and(|v| !v.is_boolean())
        {
            return Err(invalid(
                "Перезапись и неизвестные параметры экспорта запрещены",
            ));
        }
        let path = args["path"]
            .as_str()
            .ok_or_else(|| invalid("Не указан путь Диска"))?
            .to_string();
        let output = args["output_path"]
            .as_str()
            .ok_or_else(|| invalid("Не указан путь сохранения"))?;
        if status
            && (["expected_size", "expected_revision", "expected_md5"]
                .iter()
                .any(|k| obj.get(*k).is_none())
                || ["review_sha256", "dry_run", "force"]
                    .iter()
                    .any(|k| obj.contains_key(*k)))
        {
            return Err(invalid(
                "Для проверки состояния необходима точная версия файла",
            ));
        }
        if ["expected_revision", "expected_size"]
            .iter()
            .any(|k| obj.get(*k).is_some_and(|v| v.as_u64().is_none()))
            || obj.get("expected_md5").is_some_and(|v| {
                !v.as_str()
                    .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            })
        {
            return Err(invalid("Неверные ожидаемые метаданные файла"));
        }
        let store = crate::account_store::AccountStore::load()?;
        let account = store.resolved_account_name(args["account"].as_str())?;
        let config = store.get_account(&account)?;
        if !config.disk.enabled {
            return Err(YacliError::Auth(
                "Диск для этой учётной записи отключён".into(),
            ));
        }
        let base = api_origin(&config.disk.rest_base_url)?;
        let dest = Destination::open(output, status)?;
        let token = crate::runtime_context::resolve_export_disk_access_token(
            &account,
            config.disk.credential_ref.as_deref(),
            remaining(deadline)?,
        )?;
        remaining(deadline)?;
        let runtime = DeadlineRuntime::new()?;
        let source = Source {
            base,
            token,
            path,
            client: reqwest::Client::builder()
                .no_proxy()
                .referer(false)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(20))
                .build()?,
        };
        let identity = runtime.block_on(source.identity(deadline))?;
        let expected_matches = !(obj
            .get("expected_size")
            .is_some_and(|v| v.as_u64() != Some(identity.size))
            || obj
                .get("expected_revision")
                .is_some_and(|v| v.as_u64() != Some(identity.revision))
            || obj.get("expected_md5").is_some_and(|v| {
                !v.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&identity.md5))
            }));
        if !expected_matches && !status {
            return Err(YacliError::Integrity(
                "Версия, размер или MD5 не совпадают с ожидаемыми".into(),
            ));
        }
        let bytes = serde_json::to_vec(&(
            &source.base,
            &account,
            &source.path,
            &identity,
            output,
            dest.inodes()?,
        ))
        .map_err(|_| invalid("Не удалось закрепить параметры экспорта"))?;
        let key = format!("{:x}", Sha256::digest(bytes));
        if !status {
            dest.check_budget(&key, identity.size)?;
        }
        remaining(deadline)?;
        args["account"] = json!(account);
        args["expected_size"] = json!(identity.size);
        args["expected_revision"] = json!(identity.revision);
        args["expected_md5"] = json!(identity.md5);
        Ok(Self {
            dest,
            source,
            account,
            identity,
            key,
            start,
            deadline,
            runtime,
            expected_matches,
        })
    }

    pub(crate) fn status(self) -> Result<Value> {
        if !self.expected_matches {
            return Ok(
                json!({"status":"unknown","reason":"Исходная версия изменилась; нужна ручная сверка без повтора"}),
            );
        }
        let mut result = self
            .dest
            .status(&self.key, self.identity.size, self.deadline)?;
        result["account"] = json!(self.account);
        result["path"] = json!(self.source.path);
        result["output_path"] = json!(self.dest.path);
        result["revision"] = json!(self.identity.revision);
        result["size"] = json!(self.identity.size);
        result["md5"] = json!(self.identity.md5);
        Ok(result)
    }

    pub(crate) fn run(
        self,
        args: &Value,
        subject: &str,
    ) -> Result<(Value, Option<DownloadedFile>)> {
        remaining(self.deadline)?;
        let dry_run = args.get("dry_run").and_then(Value::as_bool) == Some(true);
        let binding = format!(
            "{}:{}",
            self.key,
            crate::mcp::devcat::review_hash("yacli.disk.download", args)?
        );
        if dry_run {
            self.dest.revalidate()?;
            remaining(self.deadline)?;
        } else {
            consume_confirmation(args["review_sha256"].as_str(), &binding, subject)?;
        }
        let mut res = json!({"account":self.account,"path":self.source.path,"output_path":self.dest.path,
            "resource":{"path":self.source.path,"resource_type":"file","revision":self.identity.revision,
                        "size":self.identity.size,"md5":self.identity.md5}});
        if dry_run {
            res["dry_run"] = json!(true);
            res["force"] = json!(false);
            res["review_sha256"] = json!(issue_confirmation(&binding, subject)?);
            return Ok((res, None));
        }
        let mut staging = self.dest.stage(&self.key, self.identity.size)?;
        let size = self.identity.size;
        let offset = staging.file.metadata()?.len();
        if offset > size {
            return Err(invalid("Частичный файл больше исходного"));
        }
        // Полную временную копию не запрашиваем по Range: всё равно перепроверяем
        // содержимое и текущую версию. При неполной копии любой 416 — отказ.
        remaining(self.deadline)?;
        if offset < size || size == 0 {
            self.runtime.block_on(async {
                let url = self.source.ticket(self.deadline).await?;
                let mut response = self.source.body(url, offset, size, self.deadline).await?;
                staging.file.seek(SeekFrom::Start(offset))?;
                let mut len = offset;
                while let Some(chunk) = response.chunk().await.map_err(|_| {
                    YacliError::Network("Передача прервана; сначала проверьте состояние".into())
                })? {
                    remaining(self.deadline)?;
                    len = len
                        .checked_add(chunk.len() as u64)
                        .filter(|n| *n <= size)
                        .ok_or_else(|| invalid("Получено слишком много байтов"))?;
                    self.dest.check_space(chunk.len() as u64)?;
                    staging.file.write_all(&chunk)?;
                }
                if len != size {
                    return Err(invalid("Получен неполный файл"));
                }
                staging.file.sync_all()?;
                Ok::<(), YacliError>(())
            })?;
        }
        staging.file.rewind()?;
        let mut md5 = Md5::new();
        let mut sha = Sha256::new();
        let mut buf = [0; 65536];
        let mut verified = 0u64;
        loop {
            remaining(self.deadline)?;
            let n = staging.file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            verified += n as u64;
            sha.update(&buf[..n]);
            md5.update(&buf[..n]);
        }
        if verified != size || format!("{:x}", md5.finalize()) != self.identity.md5 {
            staging.discard()?;
            return Err(YacliError::Integrity(
                "Размер или MD5 полученного файла не совпали с Диском".into(),
            ));
        }
        if self.runtime.block_on(self.source.identity(self.deadline))? != self.identity {
            staging.discard()?;
            return Err(YacliError::Integrity(
                "Во время скачивания версия файла на Диске изменилась".into(),
            ));
        }
        remaining(self.deadline)?;
        let sha256 = format!("{:x}", sha.finalize());
        staging.publish(&self.dest, &self.key, &sha256, size, self.deadline)?;
        let download = DownloadedFile {
            output_path: self.dest.path.clone(),
            attempts: 1,
            bytes_written: size,
            resumed_from_bytes: offset,
            elapsed_ms: self.start.elapsed().as_millis() as u64,
            sha256,
        };
        res["download"] = json!(download);
        Ok((res, Some(download)))
    }
}

struct Confirmation {
    binding: String,
    subject: String,
    expiry: Instant,
}
fn confirmations() -> &'static Mutex<HashMap<String, Confirmation>> {
    static REVIEWS: OnceLock<Mutex<HashMap<String, Confirmation>>> = OnceLock::new();
    REVIEWS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn issue_confirmation(binding: &str, subject: &str) -> Result<String> {
    let mut reviews = confirmations()
        .lock()
        .map_err(|_| invalid("Подтверждения недоступны"))?;
    let now = Instant::now();
    reviews.retain(|_, r| r.expiry > now && !(r.subject == subject && r.binding == binding));
    if reviews.len() >= 4096 {
        return Err(invalid("Слишком много ожидающих подтверждений"));
    }
    let id = loop {
        let candidate = format!("{:x}", Sha256::digest(rand::random::<[u8; 32]>()));
        if !reviews.contains_key(&candidate) {
            break candidate;
        }
    };
    reviews.insert(
        id.clone(),
        Confirmation {
            binding: binding.into(),
            subject: subject.into(),
            expiry: now + Duration::from_secs(300),
        },
    );
    Ok(id)
}
fn consume_confirmation(id: Option<&str>, binding: &str, subject: &str) -> Result<()> {
    let mut reviews = confirmations()
        .lock()
        .map_err(|_| invalid("Подтверждения недоступны"))?;
    if let Some(id) = id {
        if reviews.get(id).is_some_and(|r| {
            r.expiry > Instant::now() && r.subject == subject && r.binding == binding
        }) {
            reviews.remove(id);
            return Ok(());
        }
    }
    Err(YacliError::Auth(
        "Требуется новое одноразовое подтверждение указанной версии".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_confirmation_cannot_be_consumed() {
        let binding = "expire-binding-fixture";
        let subject = "expire-subject-fixture";
        let id = issue_confirmation(binding, subject).unwrap();
        confirmations().lock().unwrap().get_mut(&id).unwrap().expiry =
            Instant::now() - Duration::from_secs(1);
        assert!(consume_confirmation(Some(&id), binding, subject).is_err());
        let next = issue_confirmation(binding, subject).unwrap();
        assert_ne!(id, next);
        assert!(consume_confirmation(Some(&id), binding, subject).is_err());
        assert!(consume_confirmation(Some(&next), binding, subject).is_ok());
    }
    #[test]
    fn cancelled_runtime_does_not_wait_for_blocking_resolver() {
        let runtime = DeadlineRuntime::new().unwrap();
        let (entered, observed) = std::sync::mpsc::channel();
        runtime.block_on(async {
            tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(2));
            });
            observed.recv_timeout(Duration::from_secs(1)).unwrap();
        });
        let start = Instant::now();
        drop(runtime);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn known_provider_download_origins_only() {
        let base = Url::parse("https://cloud-api.yandex.net").unwrap();
        for url in [
            "https://downloader.disk.yandex.ru/data",
            "https://downloader.disk.yandex.net/data",
            "https://example.storage.yandex.net/data",
        ] {
            assert!(transfer_origin(&Url::parse(url).unwrap(), &base));
        }
        for url in [
            "https://cloud-api.yandex.net/data",
            "https://downloader.disk.yandex.ru.evil.test/data",
            "https://storage.yandex.net/data",
            "https://a.storage.yandex.net.evil.test/data",
            "http://downloader.disk.yandex.ru/data",
            "https://downloader.disk.yandex.ru:444/data",
            "https://user@downloader.disk.yandex.ru/data",
            "https://127.0.0.1/data",
        ] {
            assert!(!transfer_origin(&Url::parse(url).unwrap(), &base));
        }
    }
}
