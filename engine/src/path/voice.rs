//! Адаптация r2o-controller/src/voice_discovery.rs для Windows.
//! Один стандартный Binding перед клиентским IP Discovery. Не создаём медиапакеты,
//! метки роутера или отдельные пробы. Для записи в каталог одного STUN недостаточно.
use super::*;
use r2o_core::stun;
use std::collections::VecDeque;
// Лимит попыток совпадает с R2O. Память выделяем по мере поступления запросов.
const LIMIT: usize = 1024;
const VOICE_SILENCE: Duration = Duration::from_secs(2);
const DISCOVERY_START_SILENCE: Duration = Duration::from_millis(500);
const VOICE_RTP_PROOF_PACKETS: u8 = r2o_core::control::VOICE_RTP_PROOF_MIN_PACKETS;
const VOICE_TRIAL_TTL: Duration = Duration::from_secs(120);
include!("rtp.rs");
enum Request {
    Discovery([u8; 4]),
    // Как в R2oVoiceSessions, учитываем до четырёх последних транзакций
    // одного сокета. Смена ID при ICE не продлевает срок ожидания.
    Binding(VecDeque<[u8; 12]>),
}
pub(super) struct Media {
    request: Request,
    start: Instant,
    attempt: usize,
    at: Instant,
    target: Target,
    recipe: Recipe,
    reply: Option<u64>,
    expired: bool,
    outgoing: RtpSequenceProgress,
    incoming: [RtpSequenceProgress; 4],
    next_stream: usize,
    serial: u64,
    confirmed: bool,
    superseded: bool,
    in_at: Option<Instant>,
    out_at: Option<Instant>,
}
// Исходная проверка допускает цифры, точки и двоеточия. На Windows
// сервер может вернуть шестнадцатеричную запись IPv6. Проверяем формат,
// соответствие пути и нулевое заполнение после адреса.
fn discovery_response(data: &[u8], ssrc: &[u8; 4], ipv6: bool) -> bool {
    if data.len() != 74
        || data[..4] != [0, 2, 0, 70]
        || data[4..8] != ssrc[..]
        || data[72..] == [0, 0]
    {
        return false;
    }
    let field = &data[8..72];
    let end = field.iter().position(|v| *v == 0).unwrap_or(field.len());
    if field[end..].iter().any(|v| *v != 0) {
        return false;
    }
    let Some(address) = std::str::from_utf8(&field[..end])
        .ok()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
    else {
        return false;
    };
    !address.is_unspecified()
        && !address.is_multicast()
        && (stun::is_discord_ip_discovery_response(data, ssrc) || ipv6 && address.is_ipv6())
}

impl Engine {
    /// Очередь возврата забирает ID сразу после process под той же блокировкой.
    /// Счётчик не сбрасывается при смене сети и повторном открытии сокета.
    pub fn voice_attempt_id(&self) -> u64 {
        self.voice_serial
    }

    /// Удаляем только попытку, для которой WinDivert не отправил запрос.
    /// Позднее сообщение очереди не должно отменять новый сеанс на том же порту.
    pub fn voice_send_failed(&mut self, serial: u64) {
        let before = self.media.len();
        self.media
            .retain(|_, m| m.serial != serial || m.reply.is_some());
        if self.media.len() != before {
            self.stats.local_errors += 1;
            if self.voice_serial == serial {
                self.stats.voice_stage = 7;
                self.stats.voice_ms = None;
            }
        }
    }

    pub(super) fn recent_media(&self, at: Instant) -> usize {
        self.media
            .values()
            .filter(|m| {
                m.confirmed
                    && m.in_at
                        .is_some_and(|t| at.saturating_duration_since(t) < VOICE_SILENCE)
                    && m.out_at
                        .is_some_and(|t| at.saturating_duration_since(t) < VOICE_SILENCE)
            })
            .count()
    }
    pub(super) fn voice_tick(&mut self, now: Instant) {
        for m in self.media.values_mut() {
            if !m.expired
                && m.reply.is_none()
                && now.duration_since(m.start) >= Duration::from_secs(5)
            {
                m.expired = true;
                self.stats.voice_timeouts += 1;
                if self.stats.voice_stage == 1 && m.serial == self.voice_serial {
                    self.stats.voice_stage = 4;
                }
            }
        }
        self.media.retain(|_, m| {
            let keep = now.duration_since(m.at) < VOICE_TRIAL_TTL
                && (m.confirmed || now.duration_since(m.start) < VOICE_TRIAL_TTL);
            if !keep && m.serial == self.voice_serial && m.reply.is_some() {
                self.stats.voice_stage = if m.confirmed { 6 } else { 5 };
            }
            keep
        });
    }
    pub(super) fn voice(
        &mut self,
        k: Key,
        packet: &[u8],
        data: &[u8],
        out: bool,
        at: Instant,
        io: &mut impl PacketIo,
    ) {
        if out && stun::is_discord_voice_request(data, k.peer.port()) {
            let discovery = stun::is_discord_ip_discovery_request(data);
            if let Some(m) = self.media.get_mut(&k) {
                // Быстрый повтор относится к той же попытке. Вспомогательный
                // запрос STUN не заменяет клиентский SSRC.
                if !m.expired && at.duration_since(m.at) < VOICE_TRIAL_TTL {
                    if !discovery {
                        if let Request::Binding(ids) = &mut m.request
                            && m.reply.is_none()
                        {
                            let id = data[8..20].try_into().unwrap();
                            if !ids.contains(&id) {
                                if ids.len() == 4 {
                                    ids.pop_front();
                                }
                                ids.push_back(id);
                            }
                        }
                        return;
                    }
                    if let Request::Discovery(ssrc) = m.request
                        && data[4..8] == ssrc
                        && at.duration_since(m.start) < DISCOVERY_START_SILENCE
                    {
                        return;
                    }
                }
            } else if self.media.len() >= LIMIT {
                return;
            }
            let Some(target) = Target::new(
                &self.network,
                k.interface,
                k.peer,
                b"discord-voice",
                SHAPE_VOICE,
                0,
            ) else {
                return;
            };
            let cached = self.config.catalog.exact(&target, now());
            let mut recipe = Recipe::Direct;
            // При повторе Windows может открыть новый сокет. Переносим только
            // выбор кандидата. Ответ, ключ, SSRC и ход обмена RTP остаются у прежнего сокета.
            let previous = self
                .media
                .values()
                .filter(|m| {
                    discovery && m.target == target && matches!(m.request, Request::Discovery(_))
                })
                .max_by_key(|m| m.serial)
                .filter(|m| {
                    m.reply.is_none()
                        && (m.expired || at.duration_since(m.start) >= DISCOVERY_START_SILENCE)
                });
            let prime = previous.map_or(cached != Some(Recipe::Direct), |m| {
                m.recipe != Recipe::VoiceBinding
            });
            let attempt = previous.map_or(1, |m| m.attempt.saturating_add(1));
            if let Some(m) = previous {
                self.stats.voice_retries += 1;
                if !m.expired
                    && self
                        .media
                        .get(&k)
                        .is_some_and(|same| same.serial == m.serial)
                {
                    self.stats.voice_timeouts += 1;
                }
            }
            let request = if discovery {
                if prime
                    && let Some(prefix) = stun::random_binding_request()
                    && let Some(binding) = udp_with_payload(packet, &prefix)
                {
                    if io.binding(&binding).is_ok() {
                        self.stats.voice_stun += 1;
                        recipe = Recipe::VoiceBinding;
                    } else {
                        self.stats.local_errors += 1;
                    }
                }
                Request::Discovery(data[4..8].try_into().unwrap())
            } else {
                let mut ids = VecDeque::with_capacity(4);
                ids.push_back(data[8..20].try_into().unwrap());
                Request::Binding(ids)
            };
            if discovery && cached == Some(recipe) {
                self.stats.cached += 1;
            }
            self.voice_serial = self.voice_serial.wrapping_add(1);
            self.stats.voice_requests += 1;
            self.stats.voice_stage = 1;
            self.stats.voice_ms = None;
            self.media.insert(
                k,
                Media {
                    request,
                    start: at,
                    attempt,
                    at,
                    target,
                    recipe,
                    reply: None,
                    expired: false,
                    serial: self.voice_serial,
                    outgoing: Default::default(),
                    incoming: Default::default(),
                    next_stream: 0,
                    confirmed: false,
                    superseded: false,
                    in_at: None,
                    out_at: None,
                },
            );
            return;
        }
        let Some(m) = self.media.get_mut(&k) else {
            return;
        };
        if m.expired || !m.confirmed && at.duration_since(m.start) >= VOICE_TRIAL_TTL {
            return;
        }
        if m.reply.is_none() {
            if out || at.duration_since(m.start) >= Duration::from_secs(5) {
                return;
            }
            let valid = match &m.request {
                Request::Discovery(ssrc) => discovery_response(data, ssrc, k.peer.is_ipv6()),
                Request::Binding(ids) => ids
                    .iter()
                    .any(|tx| stun::verified_binding_address(data, tx).is_some()),
            };
            if valid {
                m.reply = Some(at.duration_since(m.start).as_millis() as u64);
                m.at = at;
                self.stats.voice_replies += 1;
                if m.serial == self.voice_serial {
                    self.stats.voice_stage = 2;
                    self.stats.voice_ms = m.reply;
                }
            }
            return;
        }
        let Some(header) = parse_rtp_header(data) else {
            return;
        };
        // В варианте STUN первый исходящий RTP задаёт SSRC клиента.
        if out {
            let client = match m.request {
                Request::Discovery(client) => Some(client),
                Request::Binding(_) => m.outgoing.ssrc,
            };
            if client.is_some_and(|ssrc| ssrc != header.ssrc) {
                return;
            }
        }
        // Участники и демонстрация экрана присылают чередующиеся SSRC.
        // Счётчик каждого потока независим. Дубликат не продлевает активность.
        let progress = if out {
            &mut m.outgoing
        } else {
            let i = m
                .incoming
                .iter()
                .position(|v| v.ssrc == Some(header.ssrc))
                .unwrap_or_else(|| {
                    let i = m.next_stream;
                    m.next_stream = (i + 1) % m.incoming.len();
                    i
                });
            &mut m.incoming[i]
        };
        let before = (progress.ssrc, progress.last_sequence);
        progress.observe(header.ssrc, header.sequence);
        if before == (progress.ssrc, progress.last_sequence) {
            return;
        }
        m.at = at;
        if out {
            m.out_at = Some(at);
            self.stats.voice_out += 1;
        } else {
            m.in_at = Some(at);
            self.stats.voice_in += 1;
        }
        if !m.confirmed
            && m.outgoing.packets >= VOICE_RTP_PROOF_PACKETS
            && m.incoming
                .iter()
                .any(|v| v.packets >= VOICE_RTP_PROOF_PACKETS)
        {
            m.confirmed = true;
            self.stats.voice += 1;
            if m.serial == self.voice_serial {
                self.stats.voice_stage = 3;
            }
            if !m.superseded && matches!(m.request, Request::Discovery(_)) {
                let serial = m.serial;
                let attempt = m.attempt;
                let binding = Binding {
                    target: m.target.clone(),
                    recipe: m.recipe,
                    report: Default::default(),
                    evidence: Evidence::Application,
                    at: now(),
                    ms: m.reply.unwrap(),
                };
                // Параллельные сеансы продолжают учитываться в статистике.
                // Старый сокет не может отменить более новое решение для того же пути.
                for other in self.media.values_mut() {
                    if other.serial < serial && other.target == binding.target {
                        other.superseded = true;
                    }
                }
                self.config.catalog.save(binding, attempt);
                self.catalog_revision += 1;
                self.dirty = true;
            }
        }
    }
}
