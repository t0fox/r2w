//! Параметры маршрутизации локального прокси Telegram.
use r2o_core::telegram_cf::{ProxyDomainMode, normalize_proxy_domain};
use serde::{Deserialize, Serialize};

/// Источники CF Proxy и сохранённые домены независимы от списка Workers.
/// В режиме public свои домены остаются в настройках, но не используются.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ProxyInput")]
pub struct ProxyDomains {
    #[serde(serialize_with = "serialize_mode")]
    mode: ProxyDomainMode,
    domains: Vec<String>,
}

fn serialize_mode<S: serde::Serializer>(
    mode: &ProxyDomainMode,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(mode.as_str())
}

#[derive(Deserialize)]
struct ProxyInput {
    mode: String,
    domains: Vec<String>,
}

impl Default for ProxyDomains {
    fn default() -> Self {
        Self {
            mode: ProxyDomainMode::from_legacy(true),
            domains: Vec::new(),
        }
    }
}

impl TryFrom<ProxyInput> for ProxyDomains {
    type Error = &'static str;
    fn try_from(input: ProxyInput) -> Result<Self, Self::Error> {
        Self::validated(&input.mode, input.domains.iter().map(String::as_str))
    }
}

impl ProxyDomains {
    pub fn parse(mode: &str, text: &str) -> Result<Self, &'static str> {
        // Как в normalizeProxyInput панели R2O, ссылка на корень допустима
        // при вводе. По IPC и в файле передаём только домены.
        let names = text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(|s| {
                let host = s
                    .split_once("://")
                    .filter(|(scheme, _)| {
                        scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")
                    })
                    .map_or(s, |(_, host)| host);
                host.strip_suffix('/').unwrap_or(host)
            });
        Self::validated(mode, names)
    }

    fn validated<'a>(
        mode: &str,
        names: impl Iterator<Item = &'a str>,
    ) -> Result<Self, &'static str> {
        let mode = mode.parse::<ProxyDomainMode>()?;
        let mut domains = Vec::new();
        let mut length = "TG_CF_DOMAIN=".len();
        for value in names {
            let domain = normalize_proxy_domain(value)
                .ok_or("Укажите домен CF Proxy без порта, пути, имени пользователя и пароля.")?;
            if domains.contains(&domain) {
                continue;
            }
            // Лимит строки настроек из r2o-panel/src/telegram_proxy.rs.
            length += usize::from(!domains.is_empty()) + domain.len();
            if length >= 2047 {
                return Err("Список доменов CF Proxy слишком длинный.");
            }
            domains.push(domain);
        }
        Ok(Self { mode, domains })
    }

    pub fn mode(&self) -> &'static str {
        self.mode.as_str()
    }
    pub fn hosts(&self) -> &[String] {
        &self.domains
    }
    pub fn uses_public(&self) -> bool {
        self.mode.uses_public()
    }
    pub fn uses_own(&self) -> bool {
        self.mode.uses_own()
    }
    pub fn is_empty(&self) -> bool {
        !self.uses_public() && self.domains.is_empty()
    }

    pub(crate) fn is_default(&self) -> bool {
        self.mode == ProxyDomainMode::Mixed && self.domains.is_empty()
    }
}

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
    fn saved_proxy_domains_survive_mode_changes_and_legacy_settings() {
        let legacy: Config =
            serde_json::from_str(r#"{"telegram_cf":false,"telegram_workers":["worker.example"]}"#)
                .unwrap();
        assert_eq!(legacy.telegram_proxy.mode(), "mixed");
        assert!(legacy.telegram_proxy.hosts().is_empty());
        assert!(!legacy.telegram_cf);
        assert_eq!(legacy.telegram_workers.hosts(), ["worker.example"]);
        for mode in ["mixed", "own", "public"] {
            let proxy = ProxyDomains::parse(
                mode,
                "HTTPS://Private.Example./, private.example\nother.example",
            )
            .unwrap();
            assert_eq!(proxy.hosts(), ["private.example", "other.example"]);
            assert_eq!(proxy.uses_public(), mode != "own");
            assert_eq!(proxy.uses_own(), mode != "public");
            let command = Command::TelegramRoutes(legacy.telegram_workers.clone(), proxy.clone());
            assert_eq!(
                serde_json::from_slice::<Command>(&serde_json::to_vec(&command).unwrap()).unwrap(),
                command
            );
            let config = Config {
                telegram_proxy: proxy.clone(),
                ..legacy.clone()
            };
            let restored: Config =
                serde_json::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap();
            assert_eq!(restored.telegram_proxy, proxy);
            assert_eq!(restored.telegram_workers, legacy.telegram_workers);
        }
        assert!(ProxyDomains::parse("own", "").unwrap().is_empty());
        assert!(!ProxyDomains::parse("public", "").unwrap().is_empty());
    }

    #[test]
    fn invalid_proxy_settings_do_not_reach_the_service_or_state_file() {
        for value in [
            "127.0.0.1",
            "localhost",
            "proxy..org",
            "a.b",
            "host:80",
            "a.example/path",
            "user@a.example",
            "a.example?query",
            "https://a.example/path",
            "-proxy.org",
        ] {
            assert!(ProxyDomains::parse("own", value).is_err(), "{value}");
            let settings = serde_json::json!({"mode":"own","domains":[value]});
            assert!(
                serde_json::from_value::<Command>(
                    serde_json::json!({"telegram_routes":[[],settings]})
                )
                .is_err()
            );
            assert!(
                serde_json::from_value::<Config>(serde_json::json!({"telegram_proxy":settings}))
                    .is_err()
            );
        }
        assert!(ProxyDomains::parse("private", "proxy.example").is_err());
        assert!(
            serde_json::from_str::<ProxyDomains>(
                r#"{"mode":"own","domains":["https://a.example/"]}"#
            )
            .is_err()
        );
        let long = (0..256)
            .map(|id| format!("proxy-{id}.example"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(ProxyDomains::parse("mixed", &long).is_err());
    }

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
