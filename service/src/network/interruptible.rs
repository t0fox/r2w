//! Ожидание соединения и рукопожатия с возможностью отмены на Windows.
//! Закрытие дубликата сокета не прерывает уже ожидающий recv в другом потоке.
use crate::checks::Control;
use socket2::{SockAddr, Socket};
use std::io::{self, Read, Write};
use std::os::windows::io::AsRawSocket;
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock::{
    POLLRDNORM, POLLWRNORM, WSAGetLastError, WSAPOLLFD, WSAPoll,
};

#[derive(Debug)]
pub struct Stream<'a> {
    socket: Socket,
    stop: &'a Control,
    deadline: Instant,
}
impl<'a> Stream<'a> {
    pub fn new(socket: Socket, stop: &'a Control, timeout: Duration) -> Self {
        Self {
            socket,
            stop,
            deadline: Instant::now() + timeout,
        }
    }
    fn wait(&self, events: i16) -> io::Result<()> {
        let mut fd = WSAPOLLFD {
            fd: self.socket.as_raw_socket() as _,
            events,
            revents: 0,
        };
        loop {
            self.check()?;
            let left = self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 50) as i32;
            // Единственный дескриптор остаётся открытым на всё время ожидания.
            match unsafe { WSAPoll(&mut fd, 1, left) } {
                0 => continue,
                1 => return self.check(),
                _ => return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() })),
            }
        }
    }
    fn check(&self) -> io::Result<()> {
        if self.stop.stopped() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
    pub fn connect(
        socket: Socket,
        dst: &SockAddr,
        stop: &'a Control,
        timeout: Duration,
    ) -> io::Result<Socket> {
        let s = Self::new(socket, stop, timeout);
        s.check()?;
        s.socket.set_nonblocking(true)?;
        match s.socket.connect(dst) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                s.wait(POLLWRNORM)?;
                if let Some(e) = s.socket.take_error()? {
                    return Err(e);
                }
                s.socket.peer_addr()?;
            }
            result => result?,
        }
        Ok(s.socket)
    }
    fn transfer(
        &self,
        events: i16,
        mut run: impl FnMut(&Socket) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            self.check()?;
            match run(&self.socket) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.wait(events)?,
                result => return result,
            }
        }
    }
}
impl Read for Stream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.transfer(POLLRDNORM, |mut s| s.read(buf))
    }
}
impl Write for Stream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.transfer(POLLWRNORM, |mut s| s.write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.check()
    }
}
