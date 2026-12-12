//! Из r2o-telegram/src/response_observer.rs, 15bcf86, AGPL-3.0-only.
//! Проверка первого ответа Telegram в прямом WSS-потоке.

use cipher::{StreamCipher, StreamCipherSeek};
use tg_ws_proxy_rs::crypto::{AesCtr256, ProtoTag};
// Идентификатор конструктора resPQ в схеме Telegram.
const RES_PQ: u32 = 0x05162463;

const MAX_PACKET: usize = 4 * 1024 * 1024;
const MAX_ABRIDGED_RES_PQ_PADDING: usize = 128;

pub(crate) struct MtprotoResponseObserver {
    cipher: Option<AesCtr256>,
    proto: ProtoTag,
    header: [u8; 4],
    header_len: usize,
    header_needed: usize,
    header_ack: bool,
    packet_len: usize,
    packet_seen: usize,
    prefix: [u8; 40],
    prefix_len: usize,
    packet_padded: bool,
}

impl MtprotoResponseObserver {
    pub(crate) fn with_cipher(cipher: Option<AesCtr256>, proto: ProtoTag) -> Self {
        Self {
            cipher,
            proto,
            header: [0; 4],
            header_len: 0,
            header_needed: if matches!(proto, ProtoTag::Abridged) {
                0
            } else {
                4
            },
            header_ack: false,
            packet_len: 0,
            packet_seen: 0,
            prefix: [0; 40],
            prefix_len: 0,
            packet_padded: false,
        }
    }

    /// Возвращает true, когда поток содержит хотя бы один полный валидный ответ.
    /// Повреждённый поток отключает наблюдение, но не влияет на его передачу.
    pub(crate) fn observe(&mut self, payload: &[u8]) -> Result<bool, ()> {
        let mut offset = 0;
        let mut response_seen = false;
        while offset < payload.len() {
            if self.packet_len == 0 {
                if self.header_needed == 0 {
                    let byte = self.decrypt_byte(payload[offset]);
                    offset += 1;
                    self.header[0] = byte;
                    self.header_len = 1;
                    self.header_ack = false;
                    if matches!(self.proto, ProtoTag::Abridged) && byte & 0x80 != 0 {
                        self.header_ack = true;
                        self.header_needed = 4;
                    } else {
                        self.header_needed =
                            if matches!(self.proto, ProtoTag::Abridged) && byte == 0x7f {
                                4
                            } else {
                                1
                            };
                    }
                }
                while self.header_len < self.header_needed && offset < payload.len() {
                    self.header[self.header_len] = self.decrypt_byte(payload[offset]);
                    self.header_len += 1;
                    offset += 1;
                }
                if self.header_len < self.header_needed {
                    break;
                }
                if self.header_ack {
                    self.header_len = 0;
                    self.header_needed = 0;
                    self.header_ack = false;
                    continue;
                }

                self.packet_padded = false;
                let packet_len = match self.proto {
                    ProtoTag::Abridged => {
                        let words = if self.header_needed == 1 {
                            u32::from(self.header[0])
                        } else {
                            u32::from(self.header[1])
                                | (u32::from(self.header[2]) << 8)
                                | (u32::from(self.header[3]) << 16)
                        };
                        if words == 0 || words > (MAX_PACKET / 4) as u32 {
                            return Err(());
                        }
                        words as usize * 4
                    }
                    ProtoTag::Intermediate | ProtoTag::PaddedIntermediate => {
                        let raw_len = u32::from_le_bytes(self.header);
                        if matches!(self.proto, ProtoTag::Intermediate)
                            && raw_len & 0x8000_0000 != 0
                        {
                            self.header_len = 0;
                            self.header_needed = 4;
                            continue;
                        }
                        self.packet_padded = matches!(self.proto, ProtoTag::PaddedIntermediate);
                        let packet_len = (raw_len & 0x7fff_ffff) as usize;
                        if !(8..=MAX_PACKET).contains(&packet_len) {
                            return Err(());
                        }
                        packet_len
                    }
                };
                self.packet_len = packet_len;
                self.packet_seen = 0;
                self.prefix_len = 0;
            }

            let remaining = self.packet_len - self.packet_seen;
            let amount = (payload.len() - offset).min(remaining);
            let prefix_space = self.prefix.len() - self.prefix_len;
            let prefix_copy = amount.min(prefix_space);
            let prefix = &mut self.prefix[self.prefix_len..self.prefix_len + prefix_copy];
            prefix.copy_from_slice(&payload[offset..offset + prefix_copy]);
            if let Some(cipher) = &mut self.cipher {
                cipher.apply_keystream(prefix);
                if amount != prefix_copy {
                    // Длина тела нужна для границы пакета, его содержимое не проверяется.
                    let position = cipher.try_current_pos::<u64>().map_err(|_| ())?;
                    let position = position
                        .checked_add((amount - prefix_copy) as u64)
                        .ok_or(())?;
                    cipher.try_seek(position).map_err(|_| ())?;
                }
            }
            self.prefix_len += prefix_copy;
            self.packet_seen += amount;
            offset += amount;

            if self.packet_seen == self.packet_len {
                let packet_status = self.packet_valid();
                if packet_status <= 0 {
                    return Err(());
                }
                if packet_status == 1 {
                    response_seen = true;
                }
                self.packet_len = 0;
                self.packet_seen = 0;
                self.prefix_len = 0;
                self.header_len = 0;
                self.header_needed = if matches!(self.proto, ProtoTag::Abridged) {
                    0
                } else {
                    4
                };
                self.header_ack = false;
            }
        }
        Ok(response_seen)
    }

    pub(crate) fn packet_pending(&self) -> bool {
        self.header_len != 0 || self.packet_len != 0
    }

    fn decrypt_byte(&mut self, mut byte: u8) -> u8 {
        if let Some(cipher) = &mut self.cipher {
            cipher.apply_keystream(std::slice::from_mut(&mut byte));
        }
        byte
    }

    fn packet_valid(&self) -> i32 {
        if self.packet_padded
            && (8..=16).contains(&self.packet_len)
            && self.prefix_len >= 8
            && u32::from_le_bytes(self.prefix[..4].try_into().unwrap()) == u32::MAX
        {
            return 2;
        }
        if self.prefix_len < 20 {
            return 0;
        }
        if u64::from_le_bytes(self.prefix[..8].try_into().unwrap()) == 0 {
            if self.packet_len < 24 {
                return 0;
            }
            let message_id = u64::from_le_bytes(self.prefix[8..16].try_into().unwrap());
            let message_len = u32::from_le_bytes(self.prefix[16..20].try_into().unwrap());
            if message_id == 0
                || message_id >> 63 != 0
                || message_id & 3 != 1
                || message_len < 4
                || message_len as usize > self.packet_len - 20
            {
                return 0;
            }
            let padding = self.packet_len - 20 - message_len as usize;
            if self.packet_padded {
                return i32::from(padding <= 15);
            }
            if padding == 0 {
                return 1;
            }

            // В Abridged через WSS обслуживающий DC может добавить padding
            // после resPQ. Поле длины по-прежнему описывает только TL-ответ.
            return i32::from(
                matches!(self.proto, ProtoTag::Abridged)
                    && self.prefix[20..24] == RES_PQ.to_le_bytes()
                    && (56..=568).contains(&message_len)
                    && message_len.is_multiple_of(4)
                    && padding <= MAX_ABRIDGED_RES_PQ_PADDING,
            );
        }
        if self.prefix_len < 40 || self.packet_len < 40 {
            return 0;
        }
        let encrypted_len = self.packet_len - 24;
        i32::from(self.packet_padded || encrypted_len & 15 == 0)
    }
}

#[test]
fn upstream_response_vectors() {
    for line in include_str!("mtproto_response_observer.tsv")
        .lines()
        .filter(|l| !l.is_empty())
    {
        let v: Vec<_> = line.split('\t').collect();
        let proto = match v[1] {
            "1" => ProtoTag::Abridged,
            "2" => ProtoTag::Intermediate,
            "3" => ProtoTag::PaddedIntermediate,
            _ => panic!("Неизвестный транспорт"),
        };
        let mut observer = MtprotoResponseObserver::with_cipher(None, proto);
        let statuses = v[2]
            .split(';')
            .map(|hex| {
                let bytes = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect::<Vec<_>>();
                match observer.observe(&bytes) {
                    Ok(true) => "1",
                    Ok(false) => "0",
                    Err(()) => "-1",
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(statuses.join(","), v[3], "{}", v[0]);
    }
}
