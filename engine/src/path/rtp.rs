// AGPL-3.0-only. Источник — t0fox/r2o 15bcf86e7e0cf4c0e1f62b9238f22c3bc28e01e1.
// Файл crates/r2o-datapath/src/r2o_voice.rs. В коде ниже переведены только комментарии.
#[derive(Default)]
struct RtpSequenceProgress {
    ssrc: Option<[u8; 4]>,
    last_sequence: Option<u16>,
    packets: u8,
}

impl RtpSequenceProgress {
    fn observe(&mut self, ssrc: [u8; 4], sequence: u16) {
        match (self.ssrc, self.last_sequence) {
            (Some(current_ssrc), Some(last_sequence)) if current_ssrc == ssrc => {
                let advance = sequence.wrapping_sub(last_sequence);
                if advance == 0 || advance >= 0x8000 {
                    return;
                }
                self.last_sequence = Some(sequence);
                self.packets = self.packets.saturating_add(1).min(VOICE_RTP_PROOF_PACKETS);
            }
            _ => {
                self.ssrc = Some(ssrc);
                self.last_sequence = Some(sequence);
                self.packets = 1;
            }
        }
    }
}

struct RtpHeader {
    ssrc: [u8; 4],
    sequence: u16,
}

fn parse_rtp_header(payload: &[u8]) -> Option<RtpHeader> {
    if payload.len() < 12 || payload[0] >> 6 != 2 {
        return None;
    }
    // При совмещении с RTCP типы нагрузки RTP 64–95 пересекаются с типами пакетов RTCP.
    if (64..=95).contains(&(payload[1] & 0x7f)) {
        return None;
    }
    let csrc_count = usize::from(payload[0] & 0x0f);
    let mut header_length = 12_usize.checked_add(csrc_count.checked_mul(4)?)?;
    if header_length > payload.len() {
        return None;
    }
    if payload[0] & 0x10 != 0 {
        let extension = payload.get(header_length..header_length.checked_add(4)?)?;
        let extension_words = usize::from(u16::from_be_bytes([extension[2], extension[3]]));
        header_length = header_length.checked_add(4 + extension_words.checked_mul(4)?)?;
        if header_length > payload.len() {
            return None;
        }
    }
    let padding = if payload[0] & 0x20 != 0 {
        let padding = usize::from(*payload.last()?);
        if padding == 0 {
            return None;
        }
        padding
    } else {
        0
    };
    if padding > payload.len().saturating_sub(header_length)
        || payload.len().saturating_sub(header_length + padding) == 0
    {
        return None;
    }
    Some(RtpHeader {
        ssrc: payload[8..12].try_into().ok()?,
        sequence: u16::from_be_bytes([payload[2], payload[3]]),
    })
}
