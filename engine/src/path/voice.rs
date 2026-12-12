//! Windows adaptation of r2o-controller/src/voice_discovery.rs.
//! One standard Binding before the client's IP Discovery. No synthetic media,
//! no router marks or out-of-band tests, and no catalog promotion on STUN alone.
use super::*;
use r2o_core::stun;
const LIMIT: usize = 64;
const VOICE_RTP_PROOF_PACKETS: u8 = r2o_core::control::VOICE_RTP_PROOF_MIN_PACKETS;
const VOICE_TRIAL_TTL: Duration = Duration::from_secs(120);
include!("rtp.rs");
enum Request {
    Discovery([u8; 4]),
    Binding([u8; 12]),
}
pub(super) struct Media {
    request: Request,
    start: Instant,
    at: Instant,
    target: Target,
    recipe: Recipe,
    reply: Option<u64>,
    expired: bool,
    progress: [RtpSequenceProgress; 2],
    serial: u64,
    confirmed: bool,
}
impl Engine {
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
            now.duration_since(m.at) < VOICE_TRIAL_TTL
                && (m.confirmed || now.duration_since(m.start) < VOICE_TRIAL_TTL)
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
            let old = self.media.get(&k);
            if old.is_none() && self.media.len() >= LIMIT {
                return;
            }
            if let Some(m) = old {
                // A nearly simultaneous retry is the same attempt. An auxiliary
                // STUN transaction cannot supersede the client's SSRC.
                if (!m.expired && !discovery && matches!(m.request, Request::Discovery(_)))
                    || !m.expired
                        && at.duration_since(m.start) < Duration::from_millis(300)
                        && (discovery == matches!(m.request, Request::Discovery(_)))
                {
                    return;
                }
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
            let previous =
                old.filter(|m| matches!(m.request, Request::Discovery(_)) && m.reply.is_none());
            let prime = previous.map_or(cached != Some(Recipe::Direct), |m| {
                m.recipe != Recipe::VoiceBinding
            });
            if previous.is_some_and(|m| !m.expired) {
                self.stats.voice_timeouts += 1;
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
                Request::Binding(data[8..20].try_into().unwrap())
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
                    at,
                    target,
                    recipe,
                    reply: None,
                    expired: false,
                    serial: self.voice_serial,
                    progress: Default::default(),
                    confirmed: false,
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
            let valid = match m.request {
                Request::Discovery(ssrc) => {
                    stun::is_discord_ip_discovery_response(data, &ssrc)
                        && data[8..72]
                            .split(|&b| b == 0)
                            .next()
                            .and_then(|b| std::str::from_utf8(b).ok())
                            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                            .is_some_and(|ip| !ip.is_unspecified() && !ip.is_multicast())
                }
                Request::Binding(tx) => stun::verified_binding_address(data, &tx).is_some(),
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
        if let Request::Discovery(client) = m.request
            && out
            && header.ssrc != client
        {
            return;
        }
        m.progress[out as usize].observe(header.ssrc, header.sequence);
        m.at = at;
        if out {
            self.stats.voice_out += 1;
        } else {
            self.stats.voice_in += 1;
        }
        if !m.confirmed
            && m.progress
                .iter()
                .all(|v| v.packets >= VOICE_RTP_PROOF_PACKETS)
        {
            m.confirmed = true;
            self.stats.voice += 1;
            if m.serial == self.voice_serial {
                self.stats.voice_stage = 3;
            }
            if matches!(m.request, Request::Discovery(_)) {
                self.config.catalog.save(
                    Binding {
                        target: m.target.clone(),
                        recipe: m.recipe,
                        evidence: Evidence::Application,
                        at: now(),
                        ms: m.reply.unwrap(),
                    },
                    1,
                );
                self.catalog_revision += 1;
                self.dirty = true;
            }
        }
    }
}
