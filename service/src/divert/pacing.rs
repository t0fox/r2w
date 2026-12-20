//! Возврат оригинала IP Discovery по сроку отдельного пакета.
//! Как в r2o-datapath/src/scheduler.rs, число отложенных пакетов ограничено.
//! Поток возврата завершается до освобождения дескриптора WinDivert.
use super::*;
use std::{
    sync::mpsc::{self, SyncSender},
    time::{Duration, Instant},
};

const MAX_SCHEDULED_PACKETS: usize = 128;
const INTERVAL: Duration = Duration::from_millis(15);

struct Pending {
    due: Instant,
    address: Address,
    bytes: Box<[u8]>,
    attempt: u64,
}

pub(super) struct Queue {
    sender: Option<SyncSender<Pending>>,
    thread: Option<JoinHandle<()>>,
}

impl Queue {
    pub(super) fn start(
        handle: usize,
        stop: Arc<AtomicBool>,
        engine: Arc<Mutex<Engine>>,
    ) -> io::Result<Self> {
        let mut scratch = Vec::new();
        Self::spawn(move |packet| {
            let mut tx = Sender {
                h: handle as HANDLE,
                address: packet.address,
                sniff: false,
                scratch: std::mem::take(&mut scratch),
                paced: false,
            };
            if !stop.load(Ordering::Acquire) {
                let left = packet.due.saturating_duration_since(Instant::now());
                if !left.is_zero() {
                    thread::sleep(left);
                }
            }
            if tx.send(&packet.bytes).is_err() {
                engine.lock().unwrap().voice_send_failed(packet.attempt);
            }
            scratch = tx.scratch;
        })
    }

    fn spawn(mut send: impl FnMut(Pending) + Send + 'static) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(MAX_SCHEDULED_PACKETS);
        let thread = thread::Builder::new()
            .name("voice-return".into())
            .spawn(move || {
                for packet in receiver {
                    send(packet);
                }
            })?;
        Ok(Self {
            sender: Some(sender),
            thread: Some(thread),
        })
    }

    pub(super) fn schedule(
        &self,
        at: Instant,
        address: Address,
        bytes: &[u8],
        attempt: u64,
    ) -> bool {
        self.sender.as_ref().is_some_and(|sender| {
            sender
                .try_send(Pending {
                    due: at + INTERVAL,
                    address,
                    bytes: bytes.into(),
                    attempt,
                })
                .is_ok()
        })
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parallel_requests_share_no_extra_delay_and_stop_drains_the_queue() {
        let (sent, received) = mpsc::channel();
        let start = Instant::now();
        let queue = Queue::spawn(move |packet| {
            sent.send((
                packet.due,
                packet.address.interface,
                packet.bytes,
                packet.attempt,
            ))
            .unwrap();
        })
        .unwrap();
        for n in 0..32u8 {
            let address = Address {
                interface: n.into(),
                ..Address::default()
            };
            assert!(queue.schedule(start, address, &[n; 74], 500 + n as u64));
        }
        drop(queue);
        for n in 0..32u8 {
            let (due, interface, packet, attempt) = received.recv().unwrap();
            assert_eq!(due, start + INTERVAL);
            assert_eq!(interface, u32::from(n));
            assert_eq!(attempt, 500 + n as u64);
            assert_eq!(&packet[..], &[n; 74]);
        }
        assert!(received.recv().is_err());
    }

    #[test]
    fn queue_full_leaves_delivery_to_the_caller() {
        let (notify, wait) = mpsc::channel();
        let (release, proceed) = mpsc::channel();
        let mut first = true;
        let queue = Queue::spawn(move |_| {
            if first {
                first = false;
                notify.send(()).unwrap();
                proceed.recv().unwrap();
            }
        })
        .unwrap();
        let push = || queue.schedule(Instant::now(), Address::default(), &[1; 74], 42);
        assert!(push());
        wait.recv().unwrap();
        let count = (0..=MAX_SCHEDULED_PACKETS).take_while(|_| push()).count();
        release.send(()).unwrap();
        assert_eq!(count, MAX_SCHEDULED_PACKETS);
    }
}
