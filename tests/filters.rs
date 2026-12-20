// Проверяем настоящую DLL WinDivert на искусственных пакетах без сокетов
// и сети. Включаем пакеты, для которых нет подходящих планов.
use super::*;
use std::ffi::CStr;
#[link(name = "WinDivert.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn WinDivertHelperEvalFilter(
        filter: *const i8,
        packet: *const u8,
        len: u32,
        address: *const Address,
    ) -> i32;
}
fn matches(filter: &CStr, udp: bool, out: bool, port: u16, body: &[u8]) -> bool {
    match_flags(
        filter,
        udp,
        out,
        port,
        body,
        if body.is_empty() { 0x10 } else { 0x18 },
    )
}
fn match_flags(filter: &CStr, udp: bool, out: bool, port: u16, body: &[u8], flags: u8) -> bool {
    let l4 = if udp { 8 } else { 20 };
    let mut packet = vec![0; 20 + l4];
    packet.extend_from_slice(body);
    let len = packet.len() as u16;
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet[8] = 64;
    packet[9] = if udp { 17 } else { 6 };
    packet[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
    let (src, dst) = if out { (31844, port) } else { (port, 31844) };
    packet[20..22].copy_from_slice(&src.to_be_bytes());
    packet[22..24].copy_from_slice(&dst.to_be_bytes());
    if udp {
        packet[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    } else {
        packet[32] = 0x50;
        packet[33] = flags;
    }
    let address = Address {
        bits: u32::from(out) << 17,
        ..Address::default()
    };
    unsafe {
        WinDivertHelperEvalFilter(filter.as_ptr(), packet.as_ptr(), len.into(), &address) != 0
    }
}
#[test]
fn rtc_filter_follows_upstream_signaling_ports() {
    for (name, f) in [
        ("ACTIVE", ACTIVE.as_c_str()),
        ("WATCH", WATCH.as_c_str()),
        ("VOICE", VOICE),
        ("META", META),
    ] {
        let mut pos = 0;
        let mut error = std::ptr::null();
        let valid = unsafe {
            WinDivertHelperCompileFilter(
                f.as_ptr(),
                0,
                std::ptr::null_mut(),
                0,
                &mut error,
                &mut pos,
            )
        };
        if valid == 0 {
            let reason = if error.is_null() {
                "нет сообщения".into()
            } else {
                // Указатель на статическую C-строку возвращает библиотека.
                unsafe { CStr::from_ptr(error) }.to_string_lossy()
            };
            panic!("{name}, позиция {pos}, {reason}, {f:?}");
        }
    }
    assert!(check());
    for port in [
        443, 2048, 2049, 2050, 2051, 2052, 2053, 2083, 2087, 2096, 8443, 4443, 2054,
    ] {
        let ok = engine::is_discord_rtc_websocket_port(port);
        assert_eq!(
            matches(&ACTIVE, false, true, port, &[22, 3, 3, 0, 1, 1]),
            ok,
            "hello {port}"
        );
        assert_eq!(
            matches(&WATCH, false, false, port, &[22, 3, 3, 0, 1, 2]),
            ok,
            "reply {port}"
        );
        assert_eq!(matches(&WATCH, false, false, port, &[]), ok, "ACK {port}");
        assert!(!matches(&ACTIVE, false, true, port, &[23, 3, 3, 0, 1, 1]));
    }
}
#[test]
fn discovery_diverted_once_media_sniffed_only() {
    for port in [19294, 19344, 50005, 51892] {
        let mut d = [0; 74];
        d[..4].copy_from_slice(&[0, 1, 0, 70]);
        assert!(matches(VOICE, true, true, port, &d));
        assert!(!matches(&WATCH, true, true, port, &d));
        d[1] = 2;
        assert!(matches(&WATCH, true, false, port, &d));
        for payload in [96, 111, 120, 127, 224, 239, 248, 255] {
            let audio = [128, payload, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
            for out in [true, false] {
                assert!(matches(&WATCH, true, out, port, &audio));
                assert!(!matches(VOICE, true, out, port, &audio));
                assert!(!matches(&ACTIVE, true, out, port, &audio));
            }
        }
    }
    for payload in [64, 95, 192, 223] {
        assert!(!matches(
            &WATCH,
            true,
            false,
            51892,
            &[128, payload, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        ));
    }
    assert!(matches(
        &WATCH,
        true,
        true,
        50003,
        &[
            0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    ));
}

#[test]
fn tls_client_fin_is_observed_without_intercepting_media() {
    assert!(match_flags(&WATCH, false, true, 443, &[], 0x11));
    assert!(!match_flags(&WATCH, false, true, 443, &[], 0x10));
    assert!(!match_flags(
        &WATCH,
        false,
        true,
        443,
        &[23, 3, 3, 0, 1, 1],
        0x18
    ));
    assert!(!match_flags(&ACTIVE, false, true, 443, &[], 0x11));
}

#[test]
fn raw_https_uses_existing_watch_and_active_without_double_interception() {
    for (out, flags) in [(false, 0x12), (false, 0x10), (true, 0x12)] {
        assert!(match_flags(&WATCH, false, out, 443, &[], flags));
        assert!(!match_flags(&ACTIVE, false, out, 443, &[], flags));
    }
    let hello = include_bytes!("../engine/tests/fixtures/client.bin");
    assert!(matches(&ACTIVE, false, true, 443, hello));
    assert!(!matches(&WATCH, false, true, 443, hello));
}

#[test]
fn first_syn_uses_only_active_for_unmodified_client_handshake() {
    for port in [443, 2053, 8443, 4443, 2048] {
        let eligible = engine::is_discord_rtc_websocket_port(port);
        for flags in [2, 0xc2] {
            assert_eq!(
                match_flags(&ACTIVE, false, true, port, &[], flags),
                eligible
            );
            assert!(!match_flags(&WATCH, false, true, port, &[], flags));
        }
    }
    for flags in [0x12, 0x06, 0x03] {
        assert!(!match_flags(&ACTIVE, false, true, 443, &[], flags));
        assert!(match_flags(&WATCH, false, true, 443, &[], flags));
    }
    assert!(!match_flags(&ACTIVE, false, true, 80, &[], 2));
    assert!(!match_flags(&ACTIVE, false, false, 443, &[], 2));
    let hello = include_bytes!("../engine/tests/fixtures/client.bin");
    assert!(!match_flags(&ACTIVE, false, true, 443, hello, 2));
    assert!(match_flags(&WATCH, false, true, 443, hello, 2));
}

#[test]
fn outbound_opening_filters_do_not_overlap_on_any_flags() {
    for flags in 0u8..=255 {
        for data in [&[][..], &[1u8][..]] {
            let syn = flags & 2 != 0;
            let start = syn && flags & 0x15 == 0 && data.is_empty();
            let event = syn || flags & 4 != 0 || flags & 1 != 0 && data.is_empty();
            let active = match_flags(&ACTIVE, false, true, 443, data, flags);
            let watch = match_flags(&WATCH, false, true, 443, data, flags);
            assert_eq!(
                (active, watch),
                (start, event && !start),
                "flags {flags:x}, data {data:?}"
            );
        }
    }
}
