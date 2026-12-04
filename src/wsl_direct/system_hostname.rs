    use socket2::{SockAddr, SockAddrStorage};
    use std::cell::UnsafeCell;
    use std::io;
    use std::net::SocketAddr;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Networking::WinSock::{
        FreeAddrInfoExW, GetAddrInfoExCancel, GetAddrInfoExOverlappedResult, GetAddrInfoExW,
        WSACleanup, WSAStartup, ADDRINFOEXW, AF_INET, AF_INET6, NS_ALL, SOCKADDR_IN, SOCKADDR_IN6,
        SOCK_STREAM, WSADATA, WSAVERNOTSUPPORTED, WSA_IO_INCOMPLETE, WSA_IO_PENDING,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::System::IO::OVERLAPPED;

    // The caller's cancellation predicate cannot wake the Winsock event.
    const CANCEL_POLL: Duration = Duration::from_millis(25);

    /// Resolve through the Windows namespace providers on the current worker.
    /// The deadline limits usable results. Cancellation still needs a terminal
    /// notification before the worker can release a pending request's resources.
    pub(crate) fn resolve_system_hostname_until(
        host: &str,
        port: u16,
        deadline: Instant,
        mut cancelled: impl FnMut() -> bool,
    ) -> io::Result<Vec<SocketAddr>> {
        let mut remaining = || remaining(deadline, &mut cancelled);
        remaining()?;
        if host.is_empty() || host.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid hostname",
            ));
        }
        let addresses = {
            let lookup = NativeLookup::new(host)?;
            resolve(&lookup, port, &mut remaining)?
        };
        remaining()?;
        Ok(addresses)
    }

    fn remaining(deadline: Instant, cancelled: &mut impl FnMut() -> bool) -> io::Result<Duration> {
        if cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "hostname lookup cancelled",
            ));
        }
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "hostname lookup deadline elapsed")
            })
    }

    trait Lookup {
        fn start(&self) -> i32;
        fn wait(&self, millis: u32) -> io::Result<bool>;
        fn status(&self) -> i32;
        fn cancel(&self) -> i32;
        fn addresses(&self, port: u16) -> io::Result<Vec<SocketAddr>>;
    }

    fn resolve(
        lookup: &impl Lookup,
        port: u16,
        remaining: &mut impl FnMut() -> io::Result<Duration>,
    ) -> io::Result<Vec<SocketAddr>> {
        remaining()?;
        let code = match lookup.start() {
            WSA_IO_PENDING => {
                let mut pending = Pending {
                    lookup,
                    active: true,
                };
                loop {
                    let outcome = remaining().and_then(|left| {
                        let millis = left.min(CANCEL_POLL).as_nanos().div_ceil(1_000_000) as u32;
                        pending.poll(millis)
                    });
                    match outcome {
                        Ok(Some(code)) => break code,
                        Ok(None) => continue,
                        Err(cause) => {
                            let (cancel, terminal, wait_error) = pending.cancel_and_settle();
                            return Err(stopped(cause, Some(cancel), terminal, wait_error));
                        }
                    }
                }
            }
            code => code,
        };

        remaining().map_err(|cause| stopped(cause, None, code, None))?;
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        lookup.addresses(port)
    }

    struct Pending<'a, L: Lookup> {
        lookup: &'a L,
        active: bool,
    }

    impl<L: Lookup> Pending<'_, L> {
        fn poll(&mut self, millis: u32) -> io::Result<Option<i32>> {
            if !self.lookup.wait(millis)? {
                return Ok(None);
            }
            let code = self.lookup.status();
            if matches!(code, WSA_IO_INCOMPLETE | WSA_IO_PENDING) {
                // A signal alone cannot release the owner while Winsock still
                // reports the request pending.
                return Err(io::Error::from_raw_os_error(code));
            }
            self.active = false;
            Ok(Some(code))
        }

        fn cancel_and_settle(&mut self) -> (i32, i32, Option<io::Error>) {
            let cancel = self.lookup.cancel();
            let mut wait_error = None;
            loop {
                match self.poll(INFINITE) {
                    Ok(Some(code)) => return (cancel, code, wait_error),
                    Ok(None) => (),
                    Err(error) => {
                        wait_error.get_or_insert(error);
                    }
                }
                // The event is privately owned. If Windows still reports an
                // incomplete operation or a failed wait, keep the native buffers
                // alive and retry settlement without spinning on a signaled event.
                std::thread::sleep(CANCEL_POLL);
            }
        }
    }

    impl<L: Lookup> Drop for Pending<'_, L> {
        fn drop(&mut self) {
            if self.active {
                // Also settle when the caller's cancellation predicate unwinds.
                self.cancel_and_settle();
            }
        }
    }

    fn stopped(
        cause: io::Error,
        cancel: Option<i32>,
        terminal: i32,
        wait_error: Option<io::Error>,
    ) -> io::Error {
        let mut detail = format!("{cause}. Winsock result {terminal}");
        if let Some(cancel) = cancel {
            detail.push_str(&format!(", cancel result {cancel}"));
        }
        if let Some(wait_error) = wait_error {
            detail.push_str(&format!(", settlement wait error {wait_error}"));
        }
        io::Error::new(cause.kind(), detail)
    }

    struct Winsock;

    impl Winsock {
        fn acquire() -> io::Result<Self> {
            let mut data: WSADATA = unsafe { std::mem::zeroed() };
            const VERSION_2_2: u16 = 0x0202;
            let code = unsafe { WSAStartup(VERSION_2_2, &mut data) };
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code));
            }
            let winsock = Self;
            if data.wVersion != VERSION_2_2 {
                return Err(io::Error::from_raw_os_error(WSAVERNOTSUPPORTED));
            }
            Ok(winsock)
        }
    }

    impl Drop for Winsock {
        fn drop(&mut self) {
            // This releases only this lookup's successful WSAStartup reference.
            unsafe { WSACleanup() };
        }
    }

    struct NativeLookup {
        name: Vec<u16>,
        hints: ADDRINFOEXW,
        overlapped: UnsafeCell<OVERLAPPED>,
        result: UnsafeCell<*mut ADDRINFOEXW>,
        cancel_handle: UnsafeCell<HANDLE>,
        event: OwnedHandle,
        _winsock: Winsock,
    }

    impl NativeLookup {
        fn new(host: &str) -> io::Result<Self> {
            let winsock = Winsock::acquire()?;
            let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let event = unsafe { OwnedHandle::from_raw_handle(event) };
            Ok(Self {
                name: host.encode_utf16().chain(std::iter::once(0)).collect(),
                hints: ADDRINFOEXW {
                    ai_socktype: SOCK_STREAM,
                    ..Default::default()
                },
                overlapped: UnsafeCell::new(OVERLAPPED {
                    hEvent: event.as_raw_handle(),
                    ..Default::default()
                }),
                result: UnsafeCell::new(ptr::null_mut()),
                cancel_handle: UnsafeCell::new(ptr::null_mut()),
                event,
                _winsock: winsock,
            })
        }
    }

    impl Lookup for NativeLookup {
        fn start(&self) -> i32 {
            // The pending guard borrows this owner through terminal notification.
            // Winsock may write through these cells until then, including after cancel.
            unsafe {
                GetAddrInfoExW(
                    self.name.as_ptr(),
                    ptr::null(),
                    NS_ALL,
                    ptr::null(),
                    &self.hints,
                    self.result.get(),
                    ptr::null(),
                    self.overlapped.get(),
                    None,
                    self.cancel_handle.get(),
                )
            }
        }

        fn wait(&self, millis: u32) -> io::Result<bool> {
            match unsafe { WaitForSingleObject(self.event.as_raw_handle(), millis) } {
                WAIT_OBJECT_0 => Ok(true),
                WAIT_TIMEOUT => Ok(false),
                WAIT_FAILED => Err(io::Error::last_os_error()),
                status => Err(io::Error::other(format!(
                    "unexpected Winsock event wait result {status}"
                ))),
            }
        }

        fn status(&self) -> i32 {
            unsafe { GetAddrInfoExOverlappedResult(self.overlapped.get()) }
        }

        fn cancel(&self) -> i32 {
            // This opaque handle belongs to Winsock and is only valid for this API.
            unsafe { GetAddrInfoExCancel(self.cancel_handle.get()) }
        }

        fn addresses(&self, port: u16) -> io::Result<Vec<SocketAddr>> {
            let mut addresses = Vec::new();
            let mut next = unsafe { *self.result.get() };
            while let Some(entry) = unsafe { next.as_ref() } {
                next = entry.ai_next;
                let expected_len = match entry.ai_family {
                    family if family == i32::from(AF_INET) => size_of::<SOCKADDR_IN>(),
                    family if family == i32::from(AF_INET6) => size_of::<SOCKADDR_IN6>(),
                    _ => continue,
                };
                if entry.ai_addr.is_null() || entry.ai_addrlen != expected_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Winsock sockaddr",
                    ));
                }
                let family = unsafe { ptr::addr_of!((*entry.ai_addr).sa_family).read_unaligned() };
                if i32::from(family) != entry.ai_family {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Winsock sockaddr family does not match its layout",
                    ));
                }
                // Copy the verified IPv4 or IPv6 layout into socket2's address storage.
                let mut storage = SockAddrStorage::zeroed();
                let native = unsafe {
                    ptr::copy_nonoverlapping(
                        entry.ai_addr.cast::<u8>(),
                        (&mut storage as *mut SockAddrStorage).cast::<u8>(),
                        expected_len,
                    );
                    SockAddr::new(storage, expected_len as i32)
                };
                if let Some(mut addr) = native.as_socket() {
                    addr.set_port(port);
                    addresses.push(addr);
                }
            }
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "hostname returned no IP addresses",
                ));
            }
            Ok(addresses)
        }
    }

    impl Drop for NativeLookup {
        fn drop(&mut self) {
            let result = *self.result.get_mut();
            if !result.is_null() {
                unsafe { FreeAddrInfoExW(result) };
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::cell::{Cell, RefCell};
        use std::collections::VecDeque;
        use windows_sys::Win32::Networking::WinSock::{
            WSAHOST_NOT_FOUND, WSA_E_CANCELLED, WSA_INVALID_HANDLE,
        };

        struct Fixture<'a> {
            start_code: i32,
            cancel_code: i32,
            completions: RefCell<VecDeque<i32>>,
            in_flight: Cell<bool>,
            calls: &'a RefCell<Vec<&'static str>>,
        }

        impl Lookup for Fixture<'_> {
            fn start(&self) -> i32 {
                self.calls.borrow_mut().push("start");
                self.in_flight.set(self.start_code == WSA_IO_PENDING);
                self.start_code
            }

            fn wait(&self, millis: u32) -> io::Result<bool> {
                assert!(self.in_flight.get());
                self.calls
                    .borrow_mut()
                    .push(if millis == INFINITE { "settle" } else { "wait" });
                Ok(true)
            }

            fn status(&self) -> i32 {
                self.calls.borrow_mut().push("status");
                let code = self.completions.borrow_mut().pop_front().unwrap();
                self.in_flight
                    .set(matches!(code, WSA_IO_PENDING | WSA_IO_INCOMPLETE));
                code
            }

            fn cancel(&self) -> i32 {
                assert!(self.in_flight.get());
                self.calls.borrow_mut().push("cancel");
                self.cancel_code
            }

            fn addresses(&self, port: u16) -> io::Result<Vec<SocketAddr>> {
                assert!(!self.in_flight.get());
                self.calls.borrow_mut().push("addresses");
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
            }
        }

        impl Drop for Fixture<'_> {
            fn drop(&mut self) {
                assert!(
                    !self.in_flight.get(),
                    "lookup released before terminal status"
                );
                self.calls.borrow_mut().push("release");
            }
        }

        fn fixture<'a>(
            calls: &'a RefCell<Vec<&'static str>>,
            start_code: i32,
            cancel_code: i32,
            completions: impl IntoIterator<Item = i32>,
        ) -> Fixture<'a> {
            Fixture {
                start_code,
                cancel_code,
                completions: RefCell::new(completions.into_iter().collect()),
                in_flight: Cell::new(false),
                calls,
            }
        }

        #[test]
        fn native_socket_addresses_preserve_families_and_port() {
            for ip in ["127.0.0.1", "::1"] {
                let addresses = resolve_system_hostname_until(
                    ip,
                    853,
                    Instant::now() + Duration::from_secs(5),
                    || false,
                )
                .unwrap();
                let expected = SocketAddr::new(ip.parse().unwrap(), 853);
                assert!(addresses.contains(&expected), "{addresses:?}");
            }
        }

        #[test]
        fn completed_lookup_releases_once_and_preserves_native_failure() {
            for code in [0, WSAHOST_NOT_FOUND] {
                let calls = RefCell::new(Vec::new());
                let lookup = fixture(&calls, WSA_IO_PENDING, 0, [code]);
                let result = resolve(&lookup, 443, &mut || Ok(CANCEL_POLL));
                drop(lookup);
                let mut expected_calls = vec!["start", "wait", "status"];
                if code == 0 {
                    assert_eq!(result.unwrap(), [SocketAddr::from(([127, 0, 0, 1], 443))]);
                    expected_calls.push("addresses");
                } else {
                    assert_eq!(result.unwrap_err().raw_os_error(), Some(WSAHOST_NOT_FOUND));
                }
                expected_calls.push("release");
                assert_eq!(calls.into_inner(), expected_calls);
            }
        }

        #[test]
        fn cancellation_reaps_once_even_when_completion_wins_race() {
            for (cancel, terminal) in [(0, WSA_E_CANCELLED), (WSA_INVALID_HANDLE, 0)] {
                let calls = RefCell::new(Vec::new());
                let lookup = fixture(&calls, WSA_IO_PENDING, cancel, [terminal]);
                let deadline = Instant::now() + Duration::from_secs(5);
                let error = resolve(&lookup, 853, &mut || {
                    remaining(deadline, &mut || lookup.in_flight.get())
                })
                .unwrap_err();
                drop(lookup);
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                assert!(error.to_string().contains(&format!(
                    "Winsock result {terminal}, cancel result {cancel}"
                )));
                assert_eq!(
                    calls.into_inner(),
                    ["start", "cancel", "settle", "status", "release"]
                );
            }
        }

        #[test]
        fn incomplete_signal_does_not_release_native_buffers() {
            let calls = RefCell::new(Vec::new());
            let lookup = fixture(
                &calls,
                WSA_IO_PENDING,
                0,
                [WSA_IO_INCOMPLETE, WSA_IO_INCOMPLETE, WSA_E_CANCELLED],
            );
            let error = resolve(&lookup, 853, &mut || Ok(CANCEL_POLL)).unwrap_err();
            drop(lookup);
            let detail = error.to_string();
            assert!(detail.contains(&WSA_IO_INCOMPLETE.to_string()));
            assert!(detail.contains("settlement wait error"));
            assert_eq!(
                calls.into_inner(),
                [
                    "start", "wait", "status", "cancel", "settle", "status", "settle", "status",
                    "release"
                ]
            );
        }

        #[test]
        fn deadline_expiry_cancels_and_settles_pending_lookup() {
            let calls = RefCell::new(Vec::new());
            let lookup = fixture(&calls, WSA_IO_PENDING, 0, [WSA_E_CANCELLED]);
            let error = resolve(&lookup, 443, &mut || {
                if lookup.in_flight.get() {
                    remaining(Instant::now(), &mut || false)
                } else {
                    Ok(CANCEL_POLL)
                }
            })
            .unwrap_err();
            drop(lookup);
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(
                calls.into_inner(),
                ["start", "cancel", "settle", "status", "release"]
            );
        }

        #[test]
        fn completion_after_deadline_cannot_publish_addresses() {
            let calls = RefCell::new(Vec::new());
            let lookup = fixture(&calls, WSA_IO_PENDING, 0, [0]);
            let error = resolve(&lookup, 443, &mut || {
                if calls.borrow().contains(&"status") {
                    remaining(Instant::now(), &mut || false)
                } else {
                    Ok(CANCEL_POLL)
                }
            })
            .unwrap_err();
            drop(lookup);
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(calls.into_inner(), ["start", "wait", "status", "release"]);
        }
    }
