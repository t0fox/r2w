//! Сверка имени с адресом исходного сокета через системный резолвер Windows.
//! При смене сети прерываем ожидание, не заменяя настройку DNS компьютера.
use crate::checks::Control;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    Networking::WinSock::*,
    System::{IO::OVERLAPPED, Threading::WaitForSingleObject},
};

pub(super) fn matches(host: &str, addr: IpAddr, stop: &Control) -> io::Result<bool> {
    matches_until(host, addr, stop, Instant::now() + Duration::from_secs(3))
}
pub(super) fn matches_until(
    host: &str,
    addr: IpAddr,
    stop: &Control,
    until: Instant,
) -> io::Result<bool> {
    if Instant::now() >= until {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if stop.stopped() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    if host.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let name: Vec<u16> = host.encode_utf16().chain([0]).collect();
    // Ссылка Winsock принадлежит только текущей операции. Адреса и событие
    // освобождаем до WSACleanup, в том числе при немедленной ошибке.
    unsafe {
        let rc = WSAStartup(0x0202, &mut WSADATA::default());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let event = WSACreateEvent();
        if event == 0 {
            let code = WSAGetLastError();
            WSACleanup();
            return Err(io::Error::from_raw_os_error(code));
        }
        let mut result = ptr::null_mut();
        let mut cancel = ptr::null_mut();
        let mut op = OVERLAPPED {
            hEvent: event as _,
            ..Default::default()
        };
        let mut code = GetAddrInfoExW(
            name.as_ptr(),
            ptr::null(),
            NS_ALL,
            ptr::null(),
            ptr::null(),
            &mut result,
            ptr::null(),
            &mut op,
            None,
            &mut cancel,
        );
        let mut aborted = None;
        if code == WSA_IO_PENDING {
            loop {
                let state = WaitForSingleObject(event as _, 50);
                if state == WAIT_OBJECT_0 {
                    break;
                }
                if state != WAIT_TIMEOUT || stop.stopped() || Instant::now() >= until {
                    aborted = Some(if stop.stopped() {
                        io::ErrorKind::Interrupted
                    } else {
                        io::ErrorKind::TimedOut
                    });
                    // До сигнала завершения Windows ещё может обращаться к имени,
                    // буферу результата и OVERLAPPED, включая гонку с отменой.
                    GetAddrInfoExCancel(&cancel);
                    WaitForSingleObject(event as _, u32::MAX);
                    break;
                }
            }
            code = GetAddrInfoExOverlappedResult(&op);
        }
        let mut found = false;
        if code == 0 && aborted.is_none() {
            let mut item = result;
            while let Some(a) = item.as_ref() {
                found = match addr {
                    IpAddr::V4(ip)
                        if a.ai_family == i32::from(AF_INET)
                            && !a.ai_addr.is_null()
                            && a.ai_addrlen >= size_of::<SOCKADDR_IN>() =>
                    {
                        let v = ptr::read_unaligned(a.ai_addr.cast::<SOCKADDR_IN>());
                        Ipv4Addr::from(v.sin_addr.S_un.S_addr.to_ne_bytes()) == ip
                    }
                    IpAddr::V6(ip)
                        if a.ai_family == i32::from(AF_INET6)
                            && !a.ai_addr.is_null()
                            && a.ai_addrlen >= size_of::<SOCKADDR_IN6>() =>
                    {
                        let v = ptr::read_unaligned(a.ai_addr.cast::<SOCKADDR_IN6>());
                        Ipv6Addr::from(v.sin6_addr.u.Byte) == ip
                    }
                    _ => false,
                };
                if found {
                    break;
                }
                item = a.ai_next;
            }
        }
        if !result.is_null() {
            FreeAddrInfoExW(result);
        }
        WSACloseEvent(event);
        WSACleanup();
        if let Some(reason) = aborted {
            return Err(reason.into());
        }
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_name_lookup_checks_the_complete_address_and_address_family() {
        let stop = Control::default();
        for address in ["127.0.0.1", "::1"] {
            let ip = address.parse().unwrap();
            assert!(matches(address, ip, &stop).unwrap());
            assert!(!matches(address, "127.0.0.2".parse().unwrap(), &stop).unwrap());
        }
        assert!(matches("localhost", "127.0.0.1".parse().unwrap(), &stop).unwrap());
        assert!(matches("localhost\0.example", "127.0.0.1".parse().unwrap(), &stop).is_err());
    }
}
