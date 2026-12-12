//! Параметры маршрутизации локального прокси Telegram.
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub struct Workers(Vec<String>);

impl Workers {
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        text.split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect::<Vec<_>>()
            .try_into()
    }

    pub fn hosts(&self) -> &[String] {
        &self.0
    }
}

impl TryFrom<Vec<String>> for Workers {
    type Error = &'static str;
    fn try_from(entries: Vec<String>) -> Result<Self, Self::Error> {
        // Как в R2O, допускаем адрес из панели Workers и удаляем повторы.
        let mut hosts = Vec::new();
        for entry in entries {
            let input = entry.trim().to_ascii_lowercase();
            let url = input.strip_prefix("https://").unwrap_or(&input);
            let host = url.split('/').next().unwrap_or("").trim_end_matches('.');
            if host.len() > 253
                || !host.contains('.')
                || host.parse::<std::net::IpAddr>().is_ok()
                || host.split('.').any(|s| {
                    s.is_empty()
                        || s.len() > 63
                        || s.starts_with('-')
                        || s.ends_with('-')
                        || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return Err("Укажите домен Worker без порта, имени пользователя и пароля.");
            }
            if !hosts.iter().any(|name| name == host) {
                if hosts.len() == 8 {
                    return Err("Поддерживается до восьми доменов CFWorker.");
                }
                hosts.push(host.to_owned());
            }
        }
        Ok(Self(hosts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Command, Config};

    #[test]
    fn workers_are_validated_in_settings_and_ipc() {
        let w = Workers::parse("https://A.example.org/path, a.example.org. B.example.org").unwrap();
        assert_eq!(w.hosts(), ["a.example.org", "b.example.org"]);
        for name in [
            "localhost",
            "127.0.0.1",
            "example.org:443",
            "a..org",
            "-a.example",
            "user@a.example",
            "http://example.org",
        ] {
            assert!(Workers::parse(name).is_err());
            assert!(
                serde_json::from_value::<Command>(serde_json::json!({"telegram_workers":[name]}))
                    .is_err()
            );
        }
        assert!(
            Workers::parse(
                &(1..=9)
                    .map(|i| format!("w{i}.example"))
                    .collect::<Vec<_>>()
                    .join(",")
            )
            .is_err()
        );
        let op = Command::TelegramWorkers(w);
        assert_eq!(
            serde_json::from_slice::<Command>(&serde_json::to_vec(&op).unwrap()).unwrap(),
            op
        );
        let old: Config = serde_json::from_str(r#"{"telegram_cf":false,"telegram":true}"#).unwrap();
        assert!(old.telegram && !old.telegram_cf && old.telegram_workers.hosts().is_empty());
        assert!(Config::default().telegram_cf);
        assert!(serde_json::from_str::<Config>("{}").unwrap().telegram_cf);
    }
}
