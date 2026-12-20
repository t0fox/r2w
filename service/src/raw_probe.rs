//! Пакетное измерение на собственном сокете Windows. Как в raw_probe и
//! raw_discovery R2O, различаем отправку, ACK и проверенный ответ. Номерами
//! последовательности и состоянием TCP управляет стек Windows.
use engine::{Engine, PacketIo, PacketView, Recipe, Target};
use std::{
    collections::HashMap,
    fmt, io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Condvar, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

// До 64 фоновых измерений и одна ручная проверка. Вне проб не разбираем
// пакеты второй раз. Реестр хранит метаданные, но не содержимое TLS.
type Key = (u16, SocketAddr);
const LIMIT: usize = 65;
const WATCH_GRACE: Duration = Duration::from_millis(35);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static SLOTS: LazyLock<Mutex<HashMap<Key, Arc<Slot>>>> = LazyLock::new(Default::default);

#[derive(Default, Debug, Clone, Copy)]
pub struct Proof {
    pub syn_ack: bool,
    pub sent: u16,
    pub ack: bool,
    pub tls: bool,
    pub failed: bool,
}
impl Proof {
    pub fn verified(&self) -> bool {
        self.syn_ack && self.sent > 0 && self.ack && self.tls && !self.failed
    }
}
impl fmt::Display for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mark = |v| if v { "да" } else { "нет" };
        write!(
            f,
            "RAW · SYN/ACK {} · отправлено {} · ACK {} · TLS {}",
            mark(self.syn_ack),
            self.sent,
            mark(self.ack),
            mark(self.tls)
        )?;
        if !self.verified() {
            f.write_str(" · измерение не подтверждено")?;
        }
        Ok(())
    }
}

struct Slot {
    key: Key,
    target: Target,
    recipe: Recipe,
    state: Mutex<State>,
    changed: Condvar,
}
#[derive(Clone, Copy)]
struct Hello {
    seq: u32,
    next: u32,
    end: u32,
}
#[derive(Default)]
struct State {
    local: Option<IpAddr>,
    connected: bool,
    closed: bool,
    syn: Option<u32>,
    reply: Option<(u32, u32)>,
    hello: Option<Hello>,
    sending: usize,
    proof: Proof,
}
impl State {
    // WATCH и ACTIVE обслуживают разные очереди. Сопоставление отложено:
    // копия SYN или SYN/ACK может прийти уже после отправки ClientHello.
    fn syn_ack(&self) -> bool {
        let (Some(seq), Some((ack, next))) = (self.syn, self.reply) else {
            return false;
        };
        seq == ack && self.hello.is_none_or(|h| h.seq == seq && h.next == next)
    }
    fn pending(&self) -> bool {
        self.sending > 0
            || (!self.proof.failed && self.hello.is_some() && (!self.syn_ack() || !self.proof.ack))
    }
    fn observe(&mut self, out: bool, flags: u8, seq: u32, ack: u32, empty: bool) {
        match (out, flags & 0x17) {
            (true, 0x02) if empty => self.syn = Some(seq.wrapping_add(1)),
            (false, 0x12) if empty => self.reply = Some((ack, seq.wrapping_add(1))),
            (false, 0x10) if self.hello.is_some_and(|h| h.next == seq && h.end == ack) => {
                self.proof.ack = true;
            }
            _ => {}
        }
    }
}

/// Регистрируется только после повторного DNS и проверки интерфейса в
/// network::session. До завершения connect разрешено только наблюдение.
pub struct Trace(Arc<Slot>);
impl Trace {
    pub fn start(port: u16, target: &Target, recipe: Recipe) -> io::Result<Self> {
        if port == 0
            || target.transport != 6
            || target.endpoint.port() != 443
            || !engine::public_endpoint(target.endpoint.ip())
            || !engine::Exclusions::valid_domain(&target.host)
            || target.host.starts_with(['.', '*'])
            || target.host.ends_with('.')
            || target.host.ends_with(".local")
            || target.host.ends_with(".internal")
            || target.network.is_empty()
            || target.interface == 0
            || !recipe.compatible(target)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let key = (port, target.endpoint);
        let mut slots = SLOTS.lock().unwrap();
        if slots.len() >= LIMIT || slots.contains_key(&key) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let slot = Arc::new(Slot {
            key,
            target: target.clone(),
            recipe,
            state: Mutex::default(),
            changed: Condvar::new(),
        });
        slots.insert(key, slot.clone());
        ACTIVE.store(true, Ordering::Release);
        Ok(Self(slot))
    }

    pub fn connected(&self, local: SocketAddr) -> io::Result<()> {
        let mut state = self.0.state.lock().unwrap();
        if local.port() != self.0.key.0
            || local.ip().is_unspecified()
            || local.is_ipv4() != self.0.key.1.is_ipv4()
            || state.local.is_some_and(|ip| ip != local.ip())
            || state.connected
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        state.local = Some(local.ip());
        state.connected = true;
        Ok(())
    }

    pub fn finish(self, tls: bool) -> Proof {
        // Ждём только в потоке проверки, без блокировки движка. Пропущенное
        // наблюдение не является ни подтверждением плана, ни отказом сервера.
        let (mut state, _) = self
            .0
            .changed
            .wait_timeout_while(self.0.state.lock().unwrap(), WATCH_GRACE, |s| s.pending())
            .unwrap();
        state.closed = true;
        state.proof.syn_ack = state.syn_ack();
        state.proof.tls = tls;
        state.proof.failed |= state.sending > 0
            || if state.connected {
                state.hello.is_none()
            } else {
                state.syn.is_none()
            };
        state.proof
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().closed = true;
        let mut slots = SLOTS.lock().unwrap();
        slots.remove(&self.0.key);
        ACTIVE.store(!slots.is_empty(), Ordering::Release);
    }
}

/// Возвращает true только для пакетов самой проверки. Фильтры WinDivert и
/// путь остальных соединений остаются прежними.
pub fn handle(
    packet: &[u8],
    out: bool,
    interface: u32,
    sniff: bool,
    engine: &Mutex<Engine>,
    tx: &mut impl PacketIo,
) -> bool {
    if !ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    let Some(view) = PacketView::parse(packet) else {
        return false;
    };
    let Some(tcp) = view.tcp_segment(packet) else {
        return false;
    };
    let src = SocketAddr::new(view.src.as_ip_addr(), tcp.source_port);
    let dst = SocketAddr::new(view.dst.as_ip_addr(), tcp.destination_port);
    let (local, peer) = if out { (src, dst) } else { (dst, src) };
    if peer.port() != 443 || view.total_len != packet.len() || view.fragment & 0x3fff != 0 {
        return false;
    }
    let key = (local.port(), peer);
    let Some(slot) = SLOTS.lock().unwrap().get(&key).cloned() else {
        return false;
    };
    // WATCH не ждёт движка. При захвате пакета проверяем, что регистрация
    // ещё действительна, и освобождаем движок до подготовки и отправки серии.
    let own_syn = out && tcp.flags & 0x17 == 2 && tcp.payload.is_empty();
    let permitted = !sniff && !own_syn && slot.target.interface == interface && {
        let engine = engine.lock().unwrap();
        engine.probe_registered(local.port(), peer)
            && engine.network == slot.target.network
            && !engine.config.exclusions.matches(&slot.target)
    };
    let mut state = slot.state.lock().unwrap();
    if state.closed || state.local.is_some_and(|ip| ip != local.ip()) {
        return false;
    }
    if sniff || own_syn {
        if slot.target.interface != interface {
            return false;
        }
        state.local = Some(local.ip());
        state.observe(
            out,
            tcp.flags,
            tcp.sequence,
            tcp.acknowledgment,
            tcp.payload.is_empty(),
        );
        // Исходящий SYN теперь приходит через ACTIVE. Возвращаем пакет
        // стека ровно один раз, не создавая раннюю клиентскую пробу.
        if !sniff {
            state.sending += 1;
            drop(state);
            let failed = tx.send(packet).is_err();
            state = slot.state.lock().unwrap();
            state.proof.failed |= failed;
            state.sending -= 1;
        }
        slot.changed.notify_one();
        return true;
    }
    if !out || !state.connected {
        return false;
    }
    // Не выдаём за результат плана ни прямой повтор TCP, ни отправку после
    // смены интерфейса, снятия регистрации сокета или изменения исключений.
    if state.hello.is_some() || !permitted {
        state.proof.failed = true;
        drop(state);
        let _ = tx.send(packet);
        return true;
    }
    state.hello = Some(Hello {
        seq: tcp.sequence,
        next: tcp.acknowledgment,
        end: tcp.sequence.wrapping_add(tcp.payload.len() as u32),
    });
    state.sending += 1;
    drop(state);

    // Ни реестр, ни блокировку отдельной пробы во время WinDivertSend
    // не удерживаем. Частичную отправку не засчитываем за исполнение серии.
    let mut sent = 0;
    let complete = engine::probe_packets(packet, &slot.target, slot.recipe).is_some_and(|batch| {
        batch.iter().all(|p| {
            if tx.send(p).is_err() {
                return false;
            }
            sent += 1;
            true
        })
    });
    if !complete {
        let _ = tx.send(packet);
    }
    let mut state = slot.state.lock().unwrap();
    state.proof.sent = sent;
    state.proof.failed |= !complete;
    state.sending -= 1;
    slot.changed.notify_one();
    true
}

#[cfg(test)]
mod tests;
