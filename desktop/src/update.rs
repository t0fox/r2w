//! Общий подписанный манифест Windows описывает оба приложения и драйвер.
//! Закрытый ключ не входит в сборку и не хранится в файле состояния.
use ed25519_dalek::{Signature, VerifyingKey, pkcs8::DecodePublicKey};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::PathBuf,
    time::Duration,
};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const KEY: &str = include_str!("../release-public.pem");
const MAX: u64 = 128 * 1024 * 1024;
fn feed() -> &'static str {
    option_env!("R2W_FEED").unwrap_or("https://t0fox.github.io/r2w/latest")
}
fn fetch(agent: &ureq::Agent, name: &str, limit: u64) -> Result<Vec<u8>> {
    if !feed().starts_with("https://") {
        return Err("Требуется HTTPS".into());
    }
    let mut res = agent.get(format!("{}/{name}", feed())).call()?;
    Ok(res.body_mut().with_config().limit(limit).read_to_vec()?)
}
fn manifest(data: &[u8], sig: &[u8], key: &VerifyingKey) -> Result<(semver::Version, String)> {
    key.verify_strict(data, &Signature::from_slice(sig)?)?;
    let json: serde_json::Value = serde_json::from_slice(data)?;
    if json["product"] != "io.github.t0fox.r2w" || json["target"] != "x86_64-pc-windows-msvc" {
        return Err("Другая платформа".into());
    }
    let version = semver::Version::parse(json["version"].as_str().ok_or("Нет версии")?)?;
    let hash = json["sha256"].as_str().ok_or("Нет SHA-256")?;
    if hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("Неверный SHA-256".into());
    }
    Ok((version, hash.to_ascii_lowercase()))
}
// Выбор версии в окне не является разрешением на запуск более свежего пакета.
pub struct Release {
    pub version: String,
    pub hash: String,
    pub notes: String,
    pub available: bool,
}

fn allowed(
    version: &semver::Version,
    current: &semver::Version,
    hash: &str,
    requested: Option<(&str, &str)>,
) -> Result<bool> {
    let newer = version > current;
    if let Some((selected, expected)) = requested
        && (!newer || version.to_string() != selected || hash != expected)
    {
        return Err("Выпуск изменился. Проверьте обновления ещё раз.".into());
    }
    Ok(newer)
}

pub fn run(request: Option<((String, String), PathBuf)>) -> Result<Release> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(90)))
        .build()
        .into();
    let data = fetch(&agent, "r2w.json", 4096)?;
    let sig = fetch(&agent, "r2w.json.sig", 64)?;
    let (version, hash) = manifest(&data, &sig, &VerifyingKey::from_public_key_pem(KEY)?)?;
    let available = allowed(
        &version,
        &semver::Version::parse(engine::VERSION)?,
        &hash,
        request.as_ref().map(|((v, h), _)| (v.as_str(), h.as_str())),
    )?;
    let release = Release {
        version: version.to_string(),
        hash: hash.clone(),
        available,
        notes: serde_json::from_slice::<serde_json::Value>(&data)?["notes"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_owned(),
    };
    let Some((_, dir)) = request else {
        return Ok(release);
    };
    let bytes = fetch(&agent, "R2W-Desktop-x64.exe", MAX)?;
    if format!("{:x}", Sha256::digest(&bytes)) != hash {
        return Err("Контрольная сумма установщика не совпала".into());
    }
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("R2W-{}-{}.exe", version, engine::now()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    drop(bytes);
    // До открытия образа через ShellExecute разрешаем только совместное чтение.
    let mut file = OpenOptions::new().read(true).share_mode(1).open(&path)?;
    let mut sha = Sha256::new();
    std::io::copy(&mut (&mut file).take(MAX + 1), &mut sha)?;
    if format!("{:x}", sha.finalize()) != hash {
        return Err("Файл изменился".into());
    }
    let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: usize,
            op: *const u16,
            file: *const u16,
            args: *const u16,
            dir: *const u16,
            show: i32,
        ) -> isize;
    }
    use windows_sys::core::w;
    if unsafe {
        ShellExecuteW(
            0,
            w!("runas"),
            path.as_ptr(),
            w!("/UPDATE"),
            std::ptr::null(),
            1,
        )
    } <= 32
    {
        return Err("Запуск обновления отменён".into());
    }
    Ok(release)
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn install_requires_the_same_newer_release() {
        let v = semver::Version::new(0, 1, 45);
        let next = semver::Version::new(0, 1, 46);
        assert!(allowed(&next, &v, "a", None).unwrap());
        assert!(!allowed(&v, &v, "a", None).unwrap());
        assert!(allowed(&next, &v, "b", Some(("0.1.46", "a"))).is_err());
        assert!(allowed(&next, &v, "a", Some(("0.1.46", "a"))).unwrap());
        assert!(allowed(&next, &v, "a", Some(("0.1.47", "a"))).is_err());
        assert!(allowed(&v, &next, "a", Some(("0.1.45", "a"))).is_err());
        assert!(allowed(&v, &v, "a", Some(("0.1.45", "a"))).is_err());
    }
    #[test]
    fn signature_and_target() {
        let test = SigningKey::from_bytes(&[1; 32]);
        let key = test.verifying_key();
        let body = format!(
            r#"{{"product":"io.github.t0fox.r2w","target":"x86_64-pc-windows-msvc","version":"0.2.0","sha256":"{}"}}"#,
            "0".repeat(64)
        );
        let sig = test.sign(body.as_bytes()).to_bytes();
        assert!(manifest(body.as_bytes(), &sig, &key).is_ok());
        assert!(
            manifest(
                body.as_bytes(),
                &sig,
                &VerifyingKey::from_public_key_pem(KEY).unwrap()
            )
            .is_err()
        );
        assert!(manifest(b"bad", &sig, &key).is_err());
        let wrong = body.replace("x86_64", "i686");
        assert!(
            manifest(
                wrong.as_bytes(),
                &test.sign(wrong.as_bytes()).to_bytes(),
                &key
            )
            .is_err()
        )
    }
}
