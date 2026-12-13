// Тестовые датаграммы собираются в памяти и передаются только в движок.
pub(super) fn frame(v6: bool, out: bool, port: u16, udp: bool, data: &[u8]) -> Vec<u8> {
    let l = if v6 { 40 } else { 20 };
    let h = if udp { 8 } else { 20 };
    let mut p = vec![0u8; l + h + data.len()];
    let len = p.len() as u16;
    let proto = if udp { 17 } else { 6 };
    let (a, b, sp, dp) = if out {
        (1, 2, 32100u16, port)
    } else {
        (2, 1, port, 32100)
    };
    if v6 {
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(len - 40).to_be_bytes());
        p[6] = proto;
        p[7] = 64;
        p[23] = a;
        p[39] = b
    } else {
        p[0] = 0x45;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[15] = a;
        p[19] = b
    }
    p[l..l + 2].copy_from_slice(&sp.to_be_bytes());
    p[l + 2..l + 4].copy_from_slice(&dp.to_be_bytes());
    if udp {
        p[l + 4..l + 6].copy_from_slice(&(len - l as u16).to_be_bytes());
    } else {
        let (seq, ack) = if out {
            (u32::MAX - 30, 44u32)
        } else {
            (44, 1000)
        };
        p[l + 4..l + 8].copy_from_slice(&seq.to_be_bytes());
        p[l + 8..l + 12].copy_from_slice(&ack.to_be_bytes());
        p[l + 12] = 0x50;
        p[l + 13] = 0x18;
    }
    p[l + h..].copy_from_slice(data);
    p
}
