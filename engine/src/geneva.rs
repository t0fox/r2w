//! Ручной выбор стратегии для исходящего TLS по точному открытому имени.
//! Парсер и компилятор взяты из R2O e34cb8a, AGPL-3.0-only.
mod compile;
mod parser;

use crate::{Recipe, Target};
use parser::GenevaStrategy;
use r2o_core::plan::PacketInput;
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::HashMap, io, sync::Arc};

pub use parser::canonical_strategy;

#[derive(Clone, Debug, Default, Serialize)]
#[serde(transparent)]
pub struct GenevaRules {
    text: String,
    #[serde(skip)]
    rules: Arc<HashMap<String, GenevaStrategy>>,
}

impl<'de> Deserialize<'de> for GenevaRules {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

fn parse_tree(text: &str) -> Result<GenevaStrategy, String> {
    if text.len() > GenevaRules::MAX_BYTES || !text.is_ascii() || text.contains('\0') {
        return Err("Для стратегии нужен текст ASCII до 16 КиБ".into());
    }
    let strategy =
        parser::parse_strategy(text).map_err(|e| format!("Ошибка синтаксиса Geneva — {e}"))?;
    // Парсер Geneva принимает любое значение, отличное от True, за обратный
    // порядок, а любое слово с подстрокой tcp — за TCP. Не меняем порядок
    // отправки из-за опечатки в исполняемом правиле.
    if let [tree] = &strategy.out[..]
        && strategy.inbound.is_empty()
        && matches!(
            tree.action.as_ref().map(|a| &a.kind),
            Some(parser::GenevaActionKind::Fragment { .. })
        )
    {
        let (args, trailer) = text
            .split_once('{')
            .and_then(|(_, tail)| tail.split_once('}'))
            .ok_or("Укажите fragment{tcp:N:True} или fragment{tcp:N:False}")?;
        let mut parts = args.split(':');
        if parts.next() != Some("tcp") || !matches!(parts.nth(1), Some("True" | "False")) {
            return Err("Укажите fragment{tcp:N:True} или fragment{tcp:N:False}".into());
        }
        // Канонизатор по правилам geneva_c отбрасывает последний символ
        // правой ветки даже у оборванных "(," и "(,x". Не активируем их.
        let trailer = trailer.trim_end();
        let trailer = trailer.strip_suffix('"').unwrap_or(trailer).trim_end();
        let trailer = trailer.strip_suffix("\\/").unwrap_or(trailer).trim_end();
        let trailer = trailer.strip_suffix('|').unwrap_or(trailer).trim_end();
        let trailer = trailer.strip_suffix('-').unwrap_or(trailer);
        if !matches!(trailer, "" | "(,)") {
            return Err("После fragment допустимы только пустые ветви (,)".into());
        }
    }
    Ok(strategy)
}

/// Офлайн-компиляция R2OP для записи. Эта функция не открывает сокеты и не
/// передаёт пакет обработчику WinDivert.
pub fn compile_plan_for_packet(
    text: &str,
    packet: &[u8],
    plan_id: [u8; 16],
) -> Result<Vec<u8>, String> {
    let strategy = parse_tree(text)?;
    compile::compile_plan_for_packet(&strategy, packet, plan_id)
        .map(|p| p.into_parts().0)
        .map_err(|e| e.to_string())
}

impl GenevaRules {
    pub const MAX_BYTES: usize = 16 * 1024;

    pub fn parse(text: String) -> io::Result<Self> {
        if text.len() > Self::MAX_BYTES || text.contains('\0') {
            return Err(io::Error::other(
                "Правила Geneva должны быть текстом до 16 КиБ",
            ));
        }
        let mut canonical = String::new();
        let mut rules = HashMap::new();
        for (index, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let error =
                |message: &str| io::Error::other(format!("Строка {}. {message}", index + 1));
            let (host, source) = line
                .split_once(char::is_whitespace)
                .ok_or_else(|| error("Нужны точное имя сайта и стратегия Geneva через пробел"))?;
            let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
            if r2o_core::cidr::domain(&host) != Some(host.as_str()) {
                return Err(error(
                    "Укажите точное доменное имя без адреса, маски, протокола и порта. Для IDN нужен Punycode",
                ));
            }
            if rules.contains_key(&host) {
                return Err(error("Для этого имени уже есть правило"));
            }
            let strategy = parse_tree(source.trim()).map_err(|e| error(&e))?;
            // При сохранении проверяем форму дерева и доступность компилятора.
            // Позицию разреза для отправки вычислим только по реальному пакету.
            compile::compile_strategy(&strategy, &[0; 2], 0x18, [0; 16])
                .map_err(|e| error(&e.to_string()))?;
            if !canonical.is_empty() {
                canonical.push('\n');
            }
            canonical.push_str(&host);
            canonical.push(' ');
            canonical.push_str(&strategy.canonical());
            if canonical.len() > Self::MAX_BYTES {
                return Err(error("После нормализации список Geneva превышает 16 КиБ"));
            }
            rules.insert(host, strategy);
        }
        Ok(Self {
            text: canonical,
            rules: Arc::new(rules),
        })
    }

    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn blank(&self) -> bool {
        self.rules.is_empty()
    }

    fn rule(&self, t: &Target) -> Option<&GenevaStrategy> {
        if self.blank() || t.transport != 6 {
            return None;
        }
        self.rules.get(t.host.strip_suffix('.').unwrap_or(&t.host))
    }

    pub(crate) fn matches(&self, t: &Target) -> bool {
        self.rule(t).is_some()
    }

    pub(crate) fn packets(
        &self,
        t: &Target,
        packet: &[u8],
        input: &PacketInput<'_>,
    ) -> Option<Vec<Vec<u8>>> {
        if t.prefix || !matches!(t.profile, 1 | 2) || !input.have_sni {
            return None;
        }
        let strategy = self.rule(t)?;
        let compiled = compile::compile_plan_for_packet(strategy, packet, [0; 16]).ok()?;
        let range = r2o_core::tls::complete_sni(input.payload)?;
        if !input.payload[range].eq_ignore_ascii_case(t.host.as_bytes()) {
            return None;
        }
        let actions = compiled.plan().apply(input).ok()?;
        if actions.emits.len() != 2 {
            return None;
        }
        Recipe::Geneva.build_packets(packet, input, actions)
    }
}
