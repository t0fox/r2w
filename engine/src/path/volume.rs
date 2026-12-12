//! Пассивные измерения для r2o_volume. Путь и заголовки остаются у клиента.
use super::*;
use crate::r2o_volume::*;
use std::hash::{BuildHasher, RandomState};

#[derive(Default)]
pub(super) struct Samples {
    salt: RandomState,
    partials: HashMap<(Target, u64), Pair>,
}

struct Pair {
    at: Instant,
    first: R2oVolumeObservation,
    second: Option<R2oVolumeObservation>,
}

const RETAIN: Duration = Duration::from_secs(90);

impl Samples {
    pub(super) fn request_id(&self, data: &[u8]) -> u64 {
        self.salt.hash_one(data)
    }
    // Сравниваем только один и тот же GET. Не смешиваем разные диапазоны,
    // сеансы и условия запроса. Для контроля может меняться Accept-Encoding.
    pub(super) fn resource(&self, request: &[u8]) -> Option<u64> {
        use std::hash::Hasher;
        if !request.starts_with(b"GET ") {
            return None;
        }
        let mut hash = self.salt.build_hasher();
        for line in request.split(|&v| v == 10) {
            if line
                .split(|&v| v == b':')
                .next()?
                .eq_ignore_ascii_case(b"accept-encoding")
            {
                continue;
            }
            hash.write_usize(line.len());
            hash.write(line);
        }
        Some(hash.finish())
    }

    pub(super) fn prune(&mut self, now: Instant) {
        self.partials
            .retain(|_, pair| now.saturating_duration_since(pair.at) < RETAIN);
    }

    pub(super) fn partial(&mut self, f: &Flow, at: Instant) {
        let Some(resource) = f.resource else {
            return;
        };
        let Some(obs) = observation(f) else {
            return;
        };
        if !r2o_volume_rx_partial(&obs) {
            return;
        }
        self.prune(at);
        let key = (f.target.clone(), resource);
        if let Some(pair) = self.partials.get_mut(&key) {
            if r2o_volume_rx_pair_agrees(&pair.first, &obs) {
                pair.second = Some(obs);
                return;
            }
            self.partials.remove(&key);
        }
        if self.partials.len() < 64 {
            self.partials.insert(
                key,
                Pair {
                    at,
                    first: obs,
                    second: None,
                },
            );
        }
    }

    pub(super) fn confirmed(&mut self, f: &Flow, at: Instant) -> Option<boxes::Signal> {
        let key = (f.target.clone(), f.resource?);
        let pair = self.partials.remove(&key)?;
        if at.saturating_duration_since(pair.at) >= RETAIN {
            return None;
        }
        let control = observation(f)?;
        let evidence = r2o_volume_rx_evidence(&pair.first, &pair.second?, &control)?;
        Some(boxes::Signal {
            kind: "rx-volume".into(),
            volume: evidence.cut_kb.try_into().ok()?,
            seen: 1,
            packets: evidence.cut_packets.try_into().ok()?,
            ..Default::default()
        })
    }
}

fn observation(f: &Flow) -> Option<R2oVolumeObservation> {
    let response = f.http.as_ref()?;
    if response.gap() {
        return None;
    }
    let http = &response.parser;
    if !http.headers_complete()
        || http.is_invalid()
        || http.is_halted()
        || http.body_error().is_some()
        || http.status() != 200
    {
        return None;
    }
    let mut obs = R2oVolumeObservation {
        stage: R2oVolumeProbeStage::Application,
        status: http.status(),
        body_complete: http.is_complete(),
        body_bytes: http.body_bytes(),
        body_framing_valid: true,
        data_packets: response.packets,
        ..Default::default()
    };
    let mut encoding = false;
    for line in http
        .headers()
        .split(|&v| v == 10)
        .skip(1)
        .filter(|s| !s.trim_ascii().is_empty())
    {
        let colon = line.iter().position(|&v| v == b':')?;
        let (key, rest) = line.split_at(colon);
        let value = rest[1..].trim_ascii();
        if key.eq_ignore_ascii_case(b"content-encoding") {
            if encoding {
                return None;
            }
            encoding = true;
            obs.body_encoding = if value.eq_ignore_ascii_case(b"gzip") {
                R2oVolumeRxEncoding::Gzip
            } else if value.eq_ignore_ascii_case(b"identity") {
                R2oVolumeRxEncoding::Identity
            } else {
                return None;
            };
        } else if key.eq_ignore_ascii_case(b"content-length") {
            obs.body_expected = std::str::from_utf8(value).ok()?.parse().ok()?;
            obs.body_has_length = true;
        } else if key.eq_ignore_ascii_case(b"transfer-encoding") {
            if !value.eq_ignore_ascii_case(b"chunked") {
                return None;
            }
            obs.body_chunked = true;
        }
    }
    Some(obs)
}
