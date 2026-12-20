//! Исключения по имени и адресу для локального режима Windows.
//! Разбор и индекс диапазонов — исходный r2o-core. Правила правок и удаления
//! привязок адаптированы из r2o-panel/exclusions.rs и r2o-controller/catalog.rs.
use crate::{Binding, Config, Target, domain_state::GroupKey};
use r2o_core::cidr::{Cidrs, domain, endpoint_ip};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{collections::HashSet, io, net::IpAddr, sync::Arc};

#[derive(Clone, Debug, Default, Serialize)]
#[serde(transparent)]
pub struct Exclusions {
    text: String,
    #[serde(skip)]
    ranges: Arc<Cidrs>,
}

impl<'de> Deserialize<'de> for Exclusions {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ExclusionEdit {
    Add(IpAddr),
    AddDomain(String),
    Replace { previous: String, list: String },
}

impl Exclusions {
    pub const MAX_BYTES: usize = r2o_core::cidr::MAX_BYTES;

    pub fn valid_domain(host: &str) -> bool {
        domain(host).is_some() && host.parse::<IpAddr>().is_err()
    }

    pub fn contains_host(&self, host: &str) -> bool {
        self.ranges.domains.excludes(host)
    }

    pub fn parse(text: String) -> io::Result<Self> {
        let ranges = Arc::new(Cidrs::user(&text)?);
        // Резервируем место для совместимого формата на диске до изменения каталога.
        if text.trim_start_matches('\u{feff}').lines().any(|line| {
            line.starts_with(HOST_LINE)
                || Self::valid_domain(line.split('#').next().unwrap_or_default().trim())
        }) {
            Cidrs::for_storage(&text)?;
        }
        Ok(Self { text, ranges })
    }
    pub fn text(&self) -> &str {
        &self.text
    }
    pub(crate) fn blank(&self) -> bool {
        self.text.is_empty()
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        !self.ranges.is_empty() && self.ranges.contains(ip)
    }
    pub fn matches(&self, t: &Target) -> bool {
        self.contains(t.endpoint.ip())
            || self.contains_host(&t.host)
            || (!self.ranges.is_empty() && endpoint_ip(&t.host).is_some_and(|ip| self.contains(ip)))
    }

    pub fn import_text(mut text: String, input: impl io::Read) -> io::Result<String> {
        use io::Read;
        let mut more = String::new();
        input
            .take(Self::MAX_BYTES as u64 + 1)
            .read_to_string(&mut more)?;
        if more.len() > Self::MAX_BYTES {
            return Err(io::Error::other("Файл больше 64 КиБ"));
        }
        let more = more.trim_start_matches('\u{feff}');
        if !more.is_empty() && !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&more.replace("\r\n", "\n"));
        Ok(Self::parse(text)?.text)
    }

    pub fn append(&self, rule: &str, comment: &str) -> io::Result<Self> {
        if rule.trim().is_empty()
            || rule.contains(['\n', '\r', '#'])
            || comment.contains(['\n', '\r'])
        {
            return Err(io::Error::other(
                "Укажите одно правило и однострочный комментарий",
            ));
        }
        let mut next = self.text.clone();
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(rule.trim());
        if !comment.trim().is_empty() {
            next.push_str(" # ");
            next.push_str(comment.trim());
        }
        next.push('\n');
        Self::parse(next)
    }
    pub fn edited(&self, edit: &ExclusionEdit) -> io::Result<Self> {
        let text = match edit {
            ExclusionEdit::Add(ip) => {
                if self.contains(*ip) {
                    return Ok(self.clone());
                }
                return self.append(&ip.to_string(), "");
            }
            ExclusionEdit::AddDomain(host) => {
                if !Self::valid_domain(host) {
                    return Err(io::Error::other("Укажите домен без протокола и порта"));
                }
                if self.contains_host(host) {
                    return Ok(self.clone());
                }
                return self.append(host, "");
            }
            ExclusionEdit::Replace { previous, list } => {
                if previous != &self.text {
                    return Err(io::Error::other(
                        "Список уже изменён. Скопируйте свои правки и перечитайте список.",
                    ));
                }
                list.clone()
            }
        };
        Self::parse(text)
    }
}

// В конфигурации старый парсер R2W видит комментарии вместо доменов.
// В IPC и в редактор передаём исходный список без разметки.
const HOST_LINE: &str = "#@r2o-host ";
pub(crate) fn store<S: Serializer>(list: &Exclusions, s: S) -> Result<S::Ok, S::Error> {
    let text = Cidrs::for_storage(list.text()).map_err(serde::ser::Error::custom)?;
    s.serialize_str(&text)
}

pub(crate) fn restore<'de, D: Deserializer<'de>>(d: D) -> Result<Exclusions, D::Error> {
    let text = String::deserialize(d)?;
    let text = text
        .split_inclusive('\n')
        .map(|line| line.strip_prefix(HOST_LINE).unwrap_or(line))
        .collect();
    Exclusions::parse(text).map_err(serde::de::Error::custom)
}

// В R2W одна программа может иметь независимые подтверждения в разных
// сетях и профилях. Совпадения одного имени для удаления опыта недостаточно.
fn scope(b: &Binding) -> Option<(String, String, GroupKey)> {
    Some((
        b.target.host.clone(),
        b.report.plan_id.clone(),
        GroupKey::from_target(&b.target)?,
    ))
}

impl Config {
    pub fn remove_excluded(&mut self) -> io::Result<usize> {
        let list = &self.exclusions;
        if list.blank() {
            return Ok(0);
        }
        let c = &mut self.catalog;
        c.experience.retain(|entry| !list.matches(&entry.target));
        c.prior_plans.retain(|entry| !list.matches(&entry.target));
        let before = c.rows.len();
        let mut removed = HashSet::new();
        c.rows.retain(|b| {
            if !list.matches(&b.target) {
                return true;
            }
            if let Some(key) = scope(b) {
                removed.insert(key);
            }
            false
        });
        if !removed.is_empty() {
            for b in &c.rows {
                if let Some(key) = scope(b) {
                    removed.remove(&key);
                }
            }
        }
        // Отрицательные и семейные наблюдения могут не иметь привязки.
        let state = &mut c.domain_state;
        let old_len = state.observations.len();
        state.observations.retain(|o| {
            !list.contains_host(&o.name)
                && (removed.is_empty()
                    || !removed.contains(&(o.name.clone(), o.plan_id.clone(), o.key.clone())))
        });
        if old_len != state.observations.len() {
            state.rebuild()?;
        }
        if before != c.rows.len() || old_len != state.observations.len() {
            c.discard_empty_boxes(None);
        }
        Ok(before - c.rows.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Evidence, Recipe, now};

    fn binding(host: &str, peer: &str, network: &str) -> Binding {
        Binding {
            target: Target {
                network: network.into(),
                interface: 1,
                backend: 1,
                endpoint: peer.parse().unwrap(),
                host: host.into(),
                transport: 6,
                shape: r2o_core::control::SHAPE_MODERN,
                profile: 1,
                prefix: false,
            },
            recipe: Recipe::Middle,
            evidence: Evidence::Protocol,
            at: now(),
            ms: 1,
            report: Default::default(),
        }
    }

    #[test]
    fn list_preserves_comments_limits_and_previous_version() {
        let text = "# Список\r\n192.0.2.7/25 # Общая сеть";
        let a = Exclusions::parse(text.to_owned()).unwrap();
        let add = |s: &str| ExclusionEdit::Add(s.parse().unwrap());
        assert_eq!(a.edited(&add("192.0.2.127")).unwrap().text(), text);
        let b = a.edited(&add("2001:db8::5")).unwrap();
        assert_eq!(b.text(), format!("{text}\n2001:db8::5\n"));
        let replace = ExclusionEdit::Replace {
            previous: text.into(),
            list: String::new(),
        };
        assert!(b.edited(&replace).is_err());
        assert!(a.edited(&replace).unwrap().blank());
        for invalid in [
            "# тест\n192.0.2.7:443",
            "bad",
            "::/129",
            "\0",
            "10.0.0.9/33",
        ] {
            assert!(Exclusions::parse(invalid.into()).is_err());
        }
        let max = Exclusions::parse("#".repeat(r2o_core::cidr::MAX_BYTES)).unwrap();
        assert!(max.edited(&add("192.0.2.127")).is_err());
        let original: Config = serde_json::from_str("{}").unwrap();
        assert!(original.exclusions.blank());
        assert!(
            !serde_json::to_string(&original)
                .unwrap()
                .contains("exclusions")
        );
        assert!(serde_json::from_str::<Config>(r#"{"exclusions":"invalid"}"#).is_err());
    }

    #[test]
    fn domain_import_is_bounded_and_survives_rollback() {
        assert!(Exclusions::parse("\u{feff}#@r2o-host hidden.example".into()).is_err());
        let bom_limit = "\u{feff}a.b #";
        assert!(
            Exclusions::parse(format!(
                "{bom_limit}{}",
                "#".repeat(Exclusions::MAX_BYTES - bom_limit.len())
            ))
            .is_err()
        );
        let input = "\u{feff}*.Example.org. # Домены\r\n2001:db8::1";
        let list = Exclusions::import_text("192.0.2.1".to_owned(), input.as_bytes()).unwrap();
        assert_eq!(list, "192.0.2.1\n*.Example.org. # Домены\n2001:db8::1");
        let draft = Exclusions::parse(list.clone()).unwrap();
        let same = draft
            .edited(&ExclusionEdit::AddDomain("foo.example.org".into()))
            .unwrap();
        assert_eq!(same.text(), list);
        let added = same
            .edited(&ExclusionEdit::AddDomain("a.example.net".into()))
            .unwrap();
        assert!(added.contains_host("A.example.NET."));
        assert!(!added.contains_host("b.example.net"));
        assert!(added.append("a.b\ngoogle.com", "x").is_err());
        assert!(added.append("a.b", "x\r192.0.2.9").is_err());
        let cfg = Config {
            exclusions: added,
            ..Default::default()
        };
        let disk = serde_json::to_string(&cfg).unwrap();
        assert!(disk.contains("#@r2o-host *.Example.org."));
        let restored: Config = serde_json::from_str(&disk).unwrap();
        assert_eq!(restored.exclusions.text(), cfg.exclusions.text());
        assert!(restored.exclusions.contains_host("EXAMPLE.ORG"));
        assert!(!restored.exclusions.contains_host("badexample.org"));
        assert!(Exclusions::import_text(list.clone(), &[0xff][..]).is_err());
        assert!(
            Exclusions::import_text(list, "#".repeat(Exclusions::MAX_BYTES).as_bytes()).is_err()
        );
        assert!(Exclusions::import_text(String::new(), "a.b\n".repeat(9000).as_bytes()).is_err());
    }

    #[test]
    fn domains_remove_only_covered_hosts_and_orphan_observations() {
        let mut cfg = Config::default();
        for host in ["a.example.org", "b.example.org", "badexample.org"] {
            let c = &mut cfg.catalog;
            c.save(binding(host, "192.0.2.1:443", "A"), 1);
            c.domain_state.confirmed(&c.rows[0]);
        }
        cfg.catalog
            .rows
            .retain(|b| b.target.host != "a.example.org");
        cfg.exclusions = Exclusions::parse("a.example.org".into()).unwrap();
        // Возвращаем именно число привязок для записи в журнале Windows.
        assert_eq!(cfg.remove_excluded().unwrap(), 0);
        assert_eq!(cfg.catalog.domain_state.observations.len(), 2);
        cfg.exclusions = Exclusions::parse("example.org".into()).unwrap();
        assert_eq!(cfg.remove_excluded().unwrap(), 1);
        assert_eq!(cfg.catalog.rows[0].target.host, "badexample.org");
        assert_eq!(cfg.catalog.domain_state.observations.len(), 1);
        assert_eq!(cfg.catalog.experience.len(), 1);
    }

    #[test]
    fn removing_one_server_keeps_shared_group_and_unrelated_owners() {
        let mut config = Config::default();
        for (host, peer, network) in [
            ("a.example.org", "192.0.2.1:443", "A"),
            ("a.example.org", "192.0.2.254:443", "A"),
            ("a.example.org", "192.0.2.7:8443", "A"),
            ("b.example.org", "[2001:db8::5]:443", "A"),
            ("b.example.org", "[2001:db8::6]:443", "B"),
            ("c.example.org", "192.0.2.128:443", "B"),
        ] {
            let c = &mut config.catalog;
            c.save(binding(host, peer, network), 1);
            c.domain_state.confirmed(&c.rows[0]);
        }
        assert_eq!(config.catalog.rows.len(), 6);
        assert_eq!(config.catalog.domain_state.observations.len(), 5);
        config.exclusions = Exclusions::parse("192.0.2.0/25\n2001:db8::5".into()).unwrap();
        assert_eq!(config.remove_excluded().unwrap(), 3);
        assert_eq!(config.remove_excluded().unwrap(), 0);
        let restored: Config =
            serde_json::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap();
        let c = &restored.catalog;
        assert_eq!(c.experience.len(), 3);
        assert_eq!(c.rows.len(), 3);
        assert_eq!(c.domain_state.observations.len(), 3);
        for b in &c.rows {
            assert!(!restored.exclusions.contains(b.target.endpoint.ip()));
            assert!(c.boxes.iter().any(|owner| owner.owns(b)));
            assert!(
                c.domain_state
                    .observations
                    .iter()
                    .any(|o| o.name == b.target.host
                        && o.plan_id == b.report.plan_id
                        && o.key == GroupKey::from_target(&b.target).unwrap())
            );
        }
    }
}
