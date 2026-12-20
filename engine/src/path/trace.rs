//! Numeric records from packets already selected by the WinDivert filters.
//! No addresses, raw sequence numbers, byte strings or payloads in the export.
use super::{HashMap, Instant, Key, video_host};
use r2o_core::packet::TcpSegmentView;
use std::collections::VecDeque;
pub type Row = [u32; 10];
#[derive(Default)]
pub(super) struct Trace {
    since: Option<Instant>,
    serial: u32,
    map: HashMap<Key, Track>,
    rows: VecDeque<Row>,
}
struct Track {
    id: u32,
    kind: u32,
    last: Instant,
    base: [Option<u32>; 2],
    pre: Vec<Row>,
    seen: [Option<(u32, u32, u8)>; 2],
    count: u32,
}
fn service(name: &str) -> u32 {
    let host = name.trim_end_matches('.');
    let matches = |d: &str| host == d || host.strip_suffix(d).is_some_and(|s| s.ends_with('.'));
    if video_host(host) {
        1
    } else if [
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "youtube-nocookie.com",
        "youtubei.googleapis.com",
    ]
    .into_iter()
    .any(matches)
    {
        2
    } else if matches("gateway.discord.gg") {
        3
    } else if matches("discord.media") {
        4
    } else if [
        "discord.gg",
        "discord.com",
        "discordapp.com",
        "discordapp.net",
    ]
    .into_iter()
    .any(matches)
    {
        5
    } else {
        0
    }
}
fn push(rows: &mut VecDeque<Row>, row: Row) {
    if rows.len() == 512 {
        rows.pop_front();
    }
    rows.push_back(row);
}
impl Trace {
    pub(super) fn snapshot(&self) -> Vec<Row> {
        self.rows.iter().copied().collect()
    }
    pub(super) fn identify(&mut self, k: &Key, name: &str) {
        let kind = service(name);
        if kind == 0 {
            self.map.remove(k);
            return;
        }
        if let Some(t) = self.map.get_mut(k) {
            t.kind = kind;
            for mut r in t.pre.drain(..) {
                r[2] = kind;
                push(&mut self.rows, r)
            }
        }
    }
    pub(super) fn packet(
        &mut self,
        k: Key,
        at: Instant,
        out: bool,
        tcp: Option<&TcpSegmentView>,
        ttl: u8,
        len: usize,
        voice: bool,
    ) {
        let tick = at
            .saturating_duration_since(*self.since.get_or_insert(at))
            .as_micros() as u32;
        let flags = tcp.map_or(0, |t| t.flags);
        let seq = tcp.map_or(0, |t| t.sequence);
        if self.map.get(&k).is_some_and(|t| {
            at.saturating_duration_since(t.last).as_secs() > 30
                || (out && flags & 18 == 2 && t.base[1] != Some(seq))
        }) {
            self.map.remove(&k);
        }
        if !self.map.contains_key(&k) {
            if !out || (k.transport == 17 && k.peer.port() != 443 && !voice) {
                return;
            }
            if self.map.len() >= 256 {
                self.map
                    .retain(|_, t| at.saturating_duration_since(t.last).as_secs() < 10);
                if self.map.len() >= 256 {
                    return;
                }
            }
            self.serial = self.serial.wrapping_add(1);
            self.map.insert(
                k,
                Track {
                    id: self.serial,
                    kind: if voice { 6 } else { 0 },
                    last: at,
                    base: [None; 2],
                    pre: Vec::new(),
                    seen: [None; 2],
                    count: 0,
                },
            );
        }
        let Some(t) = self.map.get_mut(&k) else {
            return;
        };
        t.last = at;
        let dir = out as usize;
        let size = len as u32;
        let repeated = tcp.is_some()
            && (size != 0 || flags & 2 != 0)
            && t.seen[dir] == Some((seq, size, flags));
        let mut rel = 0;
        let mut ack = 0;
        if let Some(seg) = tcp {
            if size != 0 || flags & 2 != 0 {
                t.seen[dir] = Some((seq, size, flags));
            }
            rel = seq.wrapping_sub(*t.base[dir].get_or_insert(seq));
            if flags & 16 != 0 {
                ack = seg
                    .acknowledgment
                    .wrapping_sub(*t.base[1 - dir].get_or_insert(seg.acknowledgment));
            }
        }
        t.count = t.count.saturating_add(1);
        // Keep opens, closes and retransmissions. Thin long media and ACK trains.
        if t.count > 32 && flags & 7 == 0 && !repeated && !t.count.is_multiple_of(128) {
            return;
        }
        let code = k.transport as u32 + if k.peer.is_ipv6() { 256 } else { 0 };
        let row = [
            tick,
            t.id,
            t.kind,
            code,
            out as u32,
            flags as u32 + 256 * repeated as u32,
            size,
            rel,
            ack,
            ttl as u32,
        ];
        if t.kind != 0 {
            push(&mut self.rows, row)
        } else if t.pre.len() < 10 {
            t.pre.push(row)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope() {
        assert_eq!(service("i.ytimg.com"), 2);
        assert_eq!(service("notdiscord.com"), 0);
        assert_eq!(service("youtube.com.invalid"), 0);
        assert_eq!(service("v.googlevideo.com"), 1);
        assert_eq!(service("gateway.discord.gg"), 3);
    }
}
