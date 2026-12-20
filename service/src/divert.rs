//! WinDivert 2.2 NETWORK для x64. Не управляем драйвером через SCM.
mod pacing;
use engine::{Engine, PacketIo};
use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
#[repr(C)]
#[derive(Default, Copy, Clone)]
struct Address {
    timestamp: i64,
    bits: u32,
    reserved: u32,
    interface: u32,
    sub: u32,
    padding: [u64; 7],
}
const _: () = assert!(size_of::<Address>() == 80);
#[link(name = "WinDivert.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn WinDivertOpen(filter: *const i8, layer: i32, priority: i16, flags: u64) -> HANDLE;
    fn WinDivertRecv(h: HANDLE, buf: *mut u8, len: u32, n: *mut u32, addr: *mut Address) -> i32;
    fn WinDivertSend(h: HANDLE, buf: *const u8, len: u32, n: *mut u32, addr: *const Address)
    -> i32;
    fn WinDivertShutdown(h: HANDLE, how: i32) -> i32;
    fn WinDivertClose(h: HANDLE) -> i32;
    fn WinDivertHelperCalcChecksums(buf: *mut u8, len: u32, addr: *mut Address, flags: u64) -> i32;
    fn WinDivertHelperCompileFilter(
        filter: *const i8,
        layer: i32,
        object: *mut i8,
        len: u32,
        error: *mut *const i8,
        pos: *mut u32,
    ) -> i32;
}
// Основной поток TLS и QUIC остаётся в ядре. Для наблюдения применяем
// SNIFF+RECV_ONLY, чтобы скорость телеметрии не ограничивала клиента.
// Согласуем фильтр ядра со списком портов RTC из R2O.
// На дополнительных портах Engine::inspect также проверяет SNI по маске
// *.discord.media и пропускает остальной трафик без изменений.
use std::{ffi::CString, sync::LazyLock};
fn tls_ports(field: &str) -> String {
    (1..=u16::MAX)
        .filter(|p| engine::is_discord_rtc_websocket_port(*p))
        .map(|p| format!("tcp.{field} == {p}"))
        .collect::<Vec<_>>()
        .join(" or ")
}
// При первом SYN только пустой исходный клиентский пакет попадает в
// ACTIVE. Возвращаем его немедленно, а саму пробу ставим на ClientHello.
const START: &str = "tcp.Syn and !tcp.Ack and !tcp.Rst and !tcp.Fin and tcp.PayloadLength == 0";
static ACTIVE: LazyLock<CString> = LazyLock::new(|| {
    let dst = tls_ports("DstPort");
    CString::new(format!(
        "!loopback and !impostor and outbound and (\
        (tcp and ({dst}) and (({START}) or (!tcp.Syn and tcp.Payload16[0] == 0x1603 and tcp.Payload[5] == 1))) or \
        (udp and udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 192))"
    ))
    .unwrap()
});
// В WATCH перечисляем остальные события явно. WinDivert отвергает
// отрицание составного выражения !(...). SYN с данными только наблюдаем.
const WATCH_TCP: &str = "tcp.Rst or (tcp.Fin and tcp.PayloadLength == 0) or \
    (tcp.Syn and (tcp.Ack or tcp.Fin or tcp.PayloadLength > 0))";
static WATCH: LazyLock<CString> = LazyLock::new(|| {
    let dst = tls_ports("DstPort");
    let src = tls_ports("SrcPort");
    CString::new(format!("!loopback and !impostor and (\
        (tcp and ((outbound and (tcp.DstPort == 80 or (({dst}) and ({WATCH_TCP})))) or \
        (inbound and (tcp.SrcPort == 80 or (({src}) and \
        (tcp.Syn or tcp.Rst or tcp.Fin or (tcp.Ack and tcp.PayloadLength == 0) or tcp.Payload16[0] == 0x1603 or tcp.Payload16[0] == 0x1503)))))) or \
        (udp and udp.SrcPort != 53 and udp.DstPort != 53 and (\
        (inbound and udp.SrcPort == 443 and udp.Payload[0] >= 192) or \
        (inbound and udp.PayloadLength == 74 and udp.Payload32[0] == 0x00020046) or \
        (((inbound and udp.SrcPort >= 50000 and udp.SrcPort <= 50099) or \
          (outbound and udp.DstPort >= 50000 and udp.DstPort <= 50099)) and \
         (udp.Payload[0] >= 128 or udp.Payload32[1] == 0x2112a442)) or \
        (udp.PayloadLength > 12 and udp.Payload[0] >= 128 and udp.Payload[0] < 192 and \
         ((udp.Payload[1] >= 96 and udp.Payload[1] <= 127) or udp.Payload[1] >= 224)))))")).unwrap()
});
// Только небольшие управляющие пакеты. Медиапоток клиента не изменяем.
const VOICE:&std::ffi::CStr=c"!loopback and !impostor and outbound and udp and udp.DstPort != 53 and udp.PayloadLength == 74 and udp.Payload32[0] == 0x00010046";
const META:&std::ffi::CStr=c"!loopback and !impostor and udp and ((outbound and udp.DstPort == 53) or (inbound and udp.SrcPort == 53))";
pub fn check() -> bool {
    [ACTIVE.as_c_str(), WATCH.as_c_str(), VOICE, META]
        .iter()
        .all(|f| unsafe {
            WinDivertHelperCompileFilter(
                f.as_ptr(),
                0,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != 0
        })
}
struct Sender {
    h: HANDLE,
    address: Address,
    sniff: bool,
    scratch: Vec<u8>,
    paced: bool,
}
impl PacketIo for Sender {
    fn binding(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send(bytes)?;
        self.paced = true;
        Ok(())
    }
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.paced {
            return Ok(());
        }

        if self.sniff {
            return Ok(());
        }
        let mut a = self.address;
        let mut n = 0;
        self.scratch.clear();
        self.scratch.extend_from_slice(bytes);
        let len = bytes.len() as u32;
        unsafe {
            if WinDivertHelperCalcChecksums(self.scratch.as_mut_ptr(), len, &mut a, 0) == 0 {
                // Неизвестный транзитный пакет сохраняет исходные флаги контрольных сумм.
                a = self.address;
                self.scratch.copy_from_slice(bytes);
            }
            if WinDivertSend(self.h, self.scratch.as_ptr(), len, &mut n, &a) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if n != len {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}
struct Worker {
    handle: usize,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<io::Result<()>>>,
}
impl Worker {
    fn spawn(filter: &'static std::ffi::CStr, engine: Arc<Mutex<Engine>>) -> io::Result<Self> {
        let sniff = filter == WATCH.as_c_str();
        let raw = unsafe {
            WinDivertOpen(
                filter.as_ptr(),
                0,
                if sniff { 10 } else { 0 },
                if sniff { 5 } else { 0 },
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut worker = Self {
            handle: raw as usize,
            stop: Arc::new(AtomicBool::new(false)),
            join: None,
        };
        let handle = worker.handle;
        let stop = worker.stop.clone();
        worker.join = Some(
            thread::Builder::new()
                .name(if sniff { "observe" } else { "divert" }.into())
                .spawn(move || {
                    let mut buf = vec![0; 65575];
                    let mut pending = None;
                    let mut tx = Sender {
                        h: handle as HANDLE,
                        address: Address::default(),
                        sniff,
                        scratch: Vec::with_capacity(4096),
                        paced: false,
                    };
                    loop {
                        let mut n = 0;
                        let ok = unsafe {
                            WinDivertRecv(
                                tx.h,
                                buf.as_mut_ptr(),
                                buf.len() as u32,
                                &mut n,
                                &mut tx.address,
                            )
                        };
                        if ok == 0 {
                            return if stop.load(Ordering::Acquire) {
                                Ok(())
                            } else {
                                Err(io::Error::last_os_error())
                            };
                        }
                        let packet = &buf[..n as usize];
                        if stop.load(Ordering::Acquire) {
                            let _ = tx.send(packet);
                            continue;
                        }
                        let out = tx.address.bits & (1 << 17) != 0;
                        if crate::raw_probe::handle(
                            packet,
                            out,
                            tx.address.interface,
                            sniff,
                            &engine,
                            &mut tx,
                        ) {
                            continue;
                        }
                        let paced = {
                            let mut engine = engine.lock().unwrap();
                            engine.process(packet, out, tx.address.interface, &mut tx);
                            tx.paced.then(|| engine.voice_attempt_id())
                        };
                        if let Some(attempt) = paced {
                            // Возвращаем каждый запрос в свой срок. Ни очередь приёма,
                            // ни блокировка движка не ждут интервала предыдущего клиента.
                            tx.paced = false;
                            let at = std::time::Instant::now();
                            if pending.is_none() {
                                pending =
                                    pacing::Queue::start(handle, stop.clone(), engine.clone()).ok();
                            }
                            if pending
                                .as_ref()
                                .is_some_and(|q| q.schedule(at, tx.address, packet, attempt))
                            {
                                continue;
                            }
                            // Переполнение очереди или нехватка ресурсов не теряет оригинал.
                            if tx.send(packet).is_err() {
                                engine.lock().unwrap().voice_send_failed(attempt);
                            }
                        }
                    }
                })?,
        );
        Ok(worker)
    }
    fn stop_receiving(&self) {
        if !self.stop.swap(true, Ordering::AcqRel) {
            // WINDIVERT_SHUTDOWN_RECV запрещает новый приём. Остаток очереди
            // можно прочитать и вернуть до закрытия дескриптора этим потоком.
            unsafe {
                WinDivertShutdown(self.handle as HANDLE, 1);
            }
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop_receiving();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        unsafe {
            WinDivertClose(self.handle as HANDLE);
        }
    }
}
pub struct Backend(Vec<Worker>, pub bool);
impl Backend {
    pub fn start(state: Arc<Mutex<Engine>>) -> io::Result<Self> {
        if !check() {
            return Err(io::Error::other("WinDivert отклонил фильтр"));
        }
        let enabled = state.lock().unwrap().config.meta_enabled;
        let mut backend = Self(Vec::with_capacity(4), enabled);
        for filter in [WATCH.as_c_str(), ACTIVE.as_c_str(), VOICE] {
            backend.0.push(Worker::spawn(filter, state.clone())?);
        }
        if enabled {
            backend.0.push(Worker::spawn(META, state)?);
        }
        Ok(backend)
    }
    pub fn failed(&self) -> bool {
        self.0
            .iter()
            .any(|w| w.join.as_ref().is_none_or(JoinHandle::is_finished))
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        // Сначала будим все приёмники, в том числе при неполном запуске.
        // Затем Drop каждого Worker дождётся возврата пакетов и закроет свой дескриптор.
        for worker in &self.0 {
            worker.stop_receiving();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/filters.rs"]
mod tests;
