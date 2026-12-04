//! Silent adapter for the vendor's original WSL standard streams.
//!
//! The vendor owns the facade's PID. The runtime owner relays opaque stdin to
//! the final WSL consumer, which writes the original outputs directly.
//! Original stdin closure cancels acquisition and holds the gateway during
//! retirement. Acquired owners remain here until actual completion.
use crate::windows_coordinator::{
    session, vendor_launch::VendorWslLaunch, OWNER_OBSERVATION_CADENCE as OBSERVATION_CADENCE,
    child_environment::receive_vendor_login_environment,
    windows_installation::{RuntimeRead, VendorLane},
};
use crate::wsl_runtime::{self, VendorAdmission};
use std::ffi::{OsString, c_void};
use std::io::{self, PipeWriter, Write};
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle, RawHandle};
use std::os::windows::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::ptr::null_mut;
use std::sync::{Arc, Mutex, TryLockError, mpsc};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Instant;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_NOT_CONNECTED, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType, ReadFile};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

pub(crate) const OWNER_ROLE: &str = "--wsl-runtime-owner";

const INVALID_LAUNCH: i32 = 64;
const ADMISSION_FAILED: i32 = 71;
const PREPARATION_FAILED: i32 = 72;
const CONSUMER_FAILED: i32 = 73;
const LIFETIME_FAILED: i32 = 74;
const CANCELLED: i32 = 75;

/// Original producer arguments, excluding only the first exact role selector.
/// Even a role-looking value in the opaque server tail is forwarded verbatim.
pub(crate) fn serve(arguments: Vec<OsString>) -> i32 {
    if VendorWslLaunch::receive(arguments.clone()).is_err() {
        return INVALID_LAUNCH;
    }
    let input = match OriginalInput::receive() {
        Ok(input) => input,
        Err(_) => return LIFETIME_FAILED,
    };
    if let Err(code) = input_status(&input) {
        return code;
    }
    let executable = match std::env::current_exe() {
        Ok(executable) => executable,
        Err(_) => return ADMISSION_FAILED,
    };
    let mut command = Command::new(executable);
    command.arg(OWNER_ROLE).args(arguments);
    inherited_server_streams(&mut command);
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW; no Job breakaway.
    if let Err(code) = input_status(&input) {
        return code;
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => return CONSUMER_FAILED,
    };
    // Blocking wait is safe only in this facade: it owns no gateway, read lease
    // or preparation task. A failed wait retains the same creator Child.
    loop {
        match child.wait() {
            Ok(exit) => return exit_code(exit),
            Err(_) => thread::sleep(OBSERVATION_CADENCE),
        }
    }
}

pub(crate) fn owner(arguments: Vec<OsString>) -> i32 {
    let launch = match VendorWslLaunch::receive(arguments) {
        Ok(launch) => launch,
        Err(_) => return INVALID_LAUNCH,
    };
    let input = match OriginalInput::receive() {
        Ok(input) => input,
        Err(_) => return LIFETIME_FAILED,
    };
    let cancellation = Arc::new(AtomicBool::new(false));
    let mut input_failure = None;
    if !continue_acquisition(&input, &cancellation, &mut input_failure) {
        return cancelled_code(&input_failure);
    }
    let observer = match InputObserver::spawn(Arc::clone(&input), Arc::clone(&cancellation)) {
        Ok(observer) => observer,
        Err(_) => return LIFETIME_FAILED,
    };
    let wanted = crate::settings::routing_snapshot();
    if !continue_acquisition(&input, &cancellation, &mut input_failure) {
        return observer.finish_with_code(cancelled_code(&input_failure));
    }
    // The one admission owner also obtains the vendor-global lane for the
    // pass-through branch. This adapter does not recreate its qualification.
    let admission = match wsl_runtime::receive_vendor(launch, wanted, &cancellation) {
        Ok(admission) => admission,
        Err(_) => return observer.finish_with_code(ADMISSION_FAILED),
    };
    match admission {
        VendorAdmission::PassThrough { program, launch, lane } => {
            let result = (|| {
                if !continue_acquisition(&input, &cancellation, &mut input_failure) {
                    return cancelled_code(&input_failure);
                }
                let (command, producer) = match wsl_runtime::passthrough_command(&program, &launch, &lane) {
                    Ok(command) => command,
                    Err(_) => return PREPARATION_FAILED,
                };
                run_consumer(command, None, &input, &cancellation, &mut input_failure, producer, || Ok(()))
            })();
            observer.finish_with_code(result)
        }
        VendorAdmission::Selected { read, lane, preparation } => {
            // These are deliberately retained on the owner thread. Only the
            // immutable preparation input and cancellation flag cross threads.
            let result = run_selected(preparation, &input, &cancellation, &mut input_failure, &lane, &read);
            // Retire the owned input observer before either lane/read pin can
            // leave this scope, including every preparation and spawn failure.
            observer.finish_with_code(result)
        }
    }
}

fn run_selected(
    preparation: wsl_runtime::RuntimePreparationInput,
    input: &Arc<OriginalInput>,
    cancellation: &Arc<AtomicBool>,
    input_failure: &mut Option<io::Error>,
    lane: &VendorLane,
    runtime: &RuntimeRead,
) -> i32 {
    if !continue_acquisition(input, cancellation, input_failure) {
        return cancelled_code(input_failure);
    }
    // The carrier is received before guest or gateway preparation can run.
    // Environment and non-replaceable pins stay on this owner thread.
    let inherited = std::env::vars_os().collect::<Vec<_>>();
    let login_environment = match lane.pin_login_producer(Some(runtime))
        .and_then(|producer| receive_vendor_login_environment(&inherited, producer)) {
        Ok(environment) => environment,
        Err(_) => return PREPARATION_FAILED,
    };
    if !continue_acquisition(input, cancellation, input_failure) {
        return cancelled_code(input_failure);
    }
    let worker_cancel = Arc::clone(cancellation);
    let preparation = match thread::Builder::new()
        .name("wsl-vendor-preparation".into())
        .spawn(move || wsl_runtime::prepare_runtime(preparation, worker_cancel))
    {
        Ok(worker) => worker,
        Err(_) => return PREPARATION_FAILED,
    };
    while !preparation.is_finished() {
        continue_acquisition(input, cancellation, input_failure);
        thread::sleep(OBSERVATION_CADENCE);
    }
    // Join only after actual completion. Cancellation never detaches a
    // blocking preparation command, its readers, or this exact thread.
    let mut recipe = match preparation.join() {
        Ok(Ok(recipe)) => recipe,
        Ok(Err(_)) | Err(_) => return PREPARATION_FAILED,
    };
    if !continue_acquisition(input, cancellation, input_failure) {
        return cancelled_code(input_failure);
    }
    let mut gateway = match recipe.take_gateway() {
        Some(spec) => match session::GatewaySession::spawn(spec, Instant::now()) {
            Ok(gateway) => Some(gateway),
            Err(failure) => {
                if let Some(mut gateway) = failure.session {
                    settle_gateway(&mut gateway);
                }
                return PREPARATION_FAILED;
            }
        },
        None => None,
    };
    if let Some(gateway) = gateway.as_mut() {
        loop {
            let update = gateway.poll();
            if !continue_acquisition(input, cancellation, input_failure) {
                settle_gateway(gateway);
                return cancelled_code(input_failure);
            }
            if gateway.ready().is_some() {
                break;
            }
            if !gateway.errors().is_empty() || update.phase == session::Phase::Settled {
                settle_gateway(gateway);
                return PREPARATION_FAILED;
            }
            thread::sleep(OBSERVATION_CADENCE);
        }
    }
    if !continue_acquisition(input, cancellation, input_failure) {
        if let Some(gateway) = gateway.as_mut() {
            settle_gateway(gateway);
        }
        return cancelled_code(input_failure);
    }
    let (command, producer) = match recipe.command(
        gateway.as_ref().and_then(session::GatewaySession::authenticated_endpoint), &inherited, login_environment) {
        Ok(command) => command,
        Err(_) => {
            if let Some(gateway) = gateway.as_mut() {
                settle_gateway(gateway);
            }
            return PREPARATION_FAILED;
        }
    };
    run_consumer(command, gateway, input, cancellation, input_failure, producer,
        || recipe.recheck_before_spawn(cancellation))
}

fn inherited_server_streams(command: &mut Command) {
    command.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
}

fn run_consumer<P>(
    mut command: Command,
    mut gateway: Option<session::GatewaySession>,
    input: &Arc<OriginalInput>,
    cancellation: &Arc<AtomicBool>,
    input_failure: &mut Option<io::Error>,
    producer: P,
    pre_spawn: impl FnOnce() -> Result<(), String>,
) -> i32 {
    if let Some(gateway) = gateway.as_mut() {
        gateway.poll();
        if gateway.ready().is_none() {
            settle_gateway(gateway);
            return PREPARATION_FAILED;
        }
    }
    if !continue_acquisition(input, cancellation, input_failure) {
        if let Some(gateway) = gateway.as_mut() {
            settle_gateway(gateway);
        }
        return cancelled_code(input_failure);
    }
    let (mut pump, reader) = match InputPump::stage(Arc::clone(input), Arc::clone(cancellation)) {
        Ok(pump) => pump,
        Err(_) => {
            if let Some(gateway) = gateway.as_mut() { settle_gateway(gateway); }
            return LIFETIME_FAILED;
        }
    };
    command.stdin(Stdio::from(reader)).stdout(Stdio::inherit()).stderr(Stdio::inherit());
    if pre_spawn().is_err() {
        let pump_clean = pump.finish();
        if let Some(gateway) = gateway.as_mut() { settle_gateway(gateway); }
        return if !pump_clean { LIFETIME_FAILED } else if cancellation.load(Ordering::SeqCst) {
            cancelled_code(input_failure)
        } else {
            PREPARATION_FAILED
        };
    }
    if !continue_acquisition(input, cancellation, input_failure) {
        let pump_clean = pump.finish();
        if let Some(gateway) = gateway.as_mut() { settle_gateway(gateway); }
        return if pump_clean { cancelled_code(input_failure) } else { LIFETIME_FAILED };
    }
    let spawned = command.spawn();
    drop(producer);
    // Command retains its input handle after spawn. Drop our last sink reader.
    drop(command);
    let mut consumer = match spawned {
        Ok(consumer) => consumer,
        Err(_) => {
            let pump_clean = pump.finish();
            if let Some(gateway) = gateway.as_mut() {
                settle_gateway(gateway);
            }
            return if pump_clean { CONSUMER_FAILED } else { LIFETIME_FAILED };
        }
    };
    let pump_started = pump.start();
    let mut observation_failure = None;
    let exit = loop {
        if !pump_started || pump.worker.is_finished() || input.observation_failed.load(Ordering::SeqCst) {
            cancellation.store(true, Ordering::SeqCst);
        }
        let accepting = !cancellation.load(Ordering::SeqCst);
        if let Some(gateway) = gateway.as_mut() {
            gateway.poll();
            if !accepting || gateway.ready().is_none() {
                gateway.request_hold(Instant::now());
            }
        }
        // While a consumer can still receive, let the pump finish any bytes
        // it already read. A failed observer stops further source reads.
        // A forced Windows relay exit would not prove Linux retirement.
        match consumer.try_wait() {
            Ok(Some(exit)) => break exit,
            Ok(None) => {}
            Err(error) => {
                observation_failure.get_or_insert(error);
                cancellation.store(true, Ordering::SeqCst);
                if let Some(gateway) = gateway.as_mut() {
                    gateway.request_hold(Instant::now());
                }
            }
        }
        thread::sleep(OBSERVATION_CADENCE);
    };
    // A sink-closed result away from this boundary does not prove retirement.
    // Only terminal child observation permits stopping any remaining pump I/O.
    let pump_clean = pump.finish();
    let gateway_clean = if let Some(gateway) = gateway.as_mut() {
        settle_gateway(gateway);
        gateway.clean_shutdown()
    } else {
        true
    };
    if !pump_started || !pump_clean || observation_failure.is_some() || input_failure.is_some() || !gateway_clean {
        LIFETIME_FAILED
    } else {
        exit_code(exit)
    }
}

fn settle_gateway(gateway: &mut session::GatewaySession) {
    gateway.request_stop(Instant::now());
    while gateway.poll().phase != session::Phase::Settled {
        thread::sleep(OBSERVATION_CADENCE);
    }
}

fn continue_acquisition(
    input: &OriginalInput,
    cancellation: &Arc<AtomicBool>,
    failure: &mut Option<io::Error>,
) -> bool {
    if cancellation.load(Ordering::SeqCst) {
        return false;
    }
    match input.is_open() {
        Ok(true) => true,
        Ok(false) => {
            cancellation.store(true, Ordering::SeqCst);
            false
        }
        Err(error) => {
            failure.get_or_insert(error);
            cancellation.store(true, Ordering::SeqCst);
            false
        }
    }
}

fn cancelled_code(failure: &Option<io::Error>) -> i32 {
    if failure.is_some() { LIFETIME_FAILED } else { CANCELLED }
}

fn input_status(input: &OriginalInput) -> Result<(), i32> {
    match input.is_open() {
        Ok(true) => Ok(()),
        Ok(false) => Err(CANCELLED),
        Err(_) => Err(LIFETIME_FAILED),
    }
}

fn exit_code(exit: ExitStatus) -> i32 {
    exit.code().unwrap_or(LIFETIME_FAILED)
}

/// Non-consuming peer-state observer that remains live during admission and
/// when the pump is blocked writing to the distinct consumer pipe.
#[must_use = "finish the input observer before releasing runtime read/lane custody"]
struct InputObserver {
    stop: Arc<AtomicBool>,
    worker: thread::JoinHandle<io::Result<()>>,
}
impl InputObserver {
    fn spawn(input: Arc<OriginalInput>, cancellation: Arc<AtomicBool>) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new().name("wsl-vendor-input-observer".into()).spawn(move || {
            while !worker_stop.load(Ordering::SeqCst) {
                match input.try_snapshot() {
                    Ok(Some(state)) if !state.connected => {
                        cancellation.store(true, Ordering::SeqCst);
                        return Ok(());
                    }
                    Ok(_) => thread::sleep(OBSERVATION_CADENCE),
                    Err(error) => {
                        cancellation.store(true, Ordering::SeqCst);
                        return Err(error);
                    }
                }
            }
            Ok(())
        })?;
        Ok(Self { stop, worker })
    }

    fn finish_with_code(self, code: i32) -> i32 {
        self.stop.store(true, Ordering::SeqCst);
        // The creator retains its thread and read handle even if observation is
        // delayed. Callers still own every applicable lane/read pin here.
        while !self.worker.is_finished() {
            thread::sleep(OBSERVATION_CADENCE);
        }
        match self.worker.join() {
            Ok(Ok(())) => code,
            Ok(Err(_)) | Err(_) => LIFETIME_FAILED,
        }
    }
}

/// One held read endpoint shared by both native inquiries and the sole pump.
/// The gate prevents a native inquiry queuing behind a Windows synchronous
/// read. No operation on the consumer pipe holds this gate.
struct OriginalInput {
    handle: OwnedHandle,
    source_gate: Mutex<()>,
    observation_failed: AtomicBool,
}

struct PipeSnapshot {
    connected: bool,
    available: usize,
}

enum InputChunk {
    Waiting,
    Data(usize),
    End,
    ObservationFailed,
}

impl OriginalInput {
    fn receive() -> io::Result<Arc<Self>> {
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "original input absent"));
        }
        Self::pin(unsafe { BorrowedHandle::borrow_raw(handle) })
    }

    fn pin(handle: BorrowedHandle<'_>) -> io::Result<Arc<Self>> {
        let handle = handle.try_clone_to_owned()?;
        let raw = handle.as_raw_handle();
        if unsafe { GetFileType(raw) } != FILE_TYPE_PIPE {
            return Err(invalid_pipe("original input is not a pipe"));
        }
        let mode: u32 = query_pipe(raw, FILE_MODE_INFORMATION)?;
        let pipe_mode: [u32; 2] = query_pipe(raw, FILE_PIPE_INFORMATION)?;
        if !matches!(mode & 0x30, 0x10 | 0x20) || pipe_mode != [0, 0] {
            return Err(invalid_pipe("original input is not a synchronous blocking byte stream"));
        }
        Ok(Arc::new(Self {
            handle, source_gate: Mutex::new(()), observation_failed: AtomicBool::new(false),
        }))
    }

    fn is_open(&self) -> io::Result<bool> {
        let _guard = self.source_gate.lock().map_err(|_| invalid_pipe("original input gate failed"))?;
        if self.observation_failed.load(Ordering::SeqCst) {
            return Err(invalid_pipe("original input observation failed"));
        }
        self.snapshot_locked().map(|state| state.connected)
    }

    fn try_snapshot(&self) -> io::Result<Option<PipeSnapshot>> {
        match self.source_gate.try_lock() {
            Ok(_guard) => match self.snapshot_locked() {
                Ok(state) => Ok(Some(state)),
                Err(error) => {
                    self.observation_failed.store(true, Ordering::SeqCst);
                    Err(error)
                }
            },
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Poisoned(_)) => Err(invalid_pipe("original input gate failed")),
        }
    }

    fn snapshot_locked(&self) -> io::Result<PipeSnapshot> {
        let info: FilePipeLocalInformation = query_pipe(self.handle.as_raw_handle(), FILE_PIPE_LOCAL_INFORMATION)?;
        if info.pipe_type != 0 {
            return Err(invalid_pipe("original input pipe type changed"));
        }
        let connected = match info.state {
            3 => true, // FILE_PIPE_CONNECTED_STATE
            4 => false, // FILE_PIPE_CLOSING_STATE, which can retain unread bytes
            1 if info.available == 0 => false, // FILE_PIPE_DISCONNECTED_STATE
            _ => return Err(invalid_pipe("unexpected original pipe state")),
        };
        Ok(PipeSnapshot { connected, available: info.available as usize })
    }

    fn read_ready(&self, buffer: &mut [u8], cancellation: &AtomicBool) -> io::Result<InputChunk> {
        let _guard = self.source_gate.lock().map_err(|_| invalid_pipe("original input gate failed"))?;
        if self.observation_failed.load(Ordering::SeqCst) {
            return Ok(InputChunk::ObservationFailed);
        }
        let state = self.snapshot_locked()?;
        if !state.connected {
            cancellation.store(true, Ordering::SeqCst);
        }
        let request = state.available.min(buffer.len());
        if request == 0 {
            return Ok(if state.connected { InputChunk::Waiting } else { InputChunk::End });
        }
        let mut received = 0;
        // Only this worker reads, and it requests no more than the available
        // bytes observed under the same gate. The pipe is pinned synchronous.
        let success = unsafe {
            ReadFile(self.handle.as_raw_handle(), buffer.as_mut_ptr(), request as u32,
                &mut received, null_mut())
        };
        if success == 0 {
            let error = io::Error::last_os_error();
            if is_pipe_closure(&error) {
                let state = self.snapshot_locked()?;
                if !state.connected && state.available == 0 {
                    cancellation.store(true, Ordering::SeqCst);
                    return Ok(InputChunk::End);
                }
            }
            return Err(error);
        }
        if received == 0 {
            // A native successful zero-byte read is not evidence of closure.
            return Ok(InputChunk::Waiting);
        }
        if received as usize > request {
            return Err(invalid_pipe("invalid original pipe read length"));
        }
        Ok(InputChunk::Data(received as usize))
    }
}

fn invalid_pipe(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn win32_code(error: &io::Error) -> Option<u32> {
    error.raw_os_error().map(|code| code as u32)
}

fn is_pipe_closure(error: &io::Error) -> bool {
    matches!(win32_code(error), Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED))
}

const FILE_MODE_INFORMATION: u32 = 16;
const FILE_PIPE_INFORMATION: u32 = 23;
const FILE_PIPE_LOCAL_INFORMATION: u32 = 24;

#[repr(C)]
#[derive(Default)]
struct FilePipeLocalInformation {
    pipe_type: u32,
    configuration: u32,
    max_instances: u32,
    current_instances: u32,
    inbound_quota: u32,
    available: u32,
    outbound_quota: u32,
    write_quota_available: u32,
    state: u32,
    end: u32,
}

#[repr(C)]
#[derive(Default)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationFile(
        file: RawHandle, status: *mut IoStatusBlock, information: *mut c_void,
        length: u32, information_class: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

// The native file-information query is synchronous and returns a final
// NTSTATUS. The only callers pass the WDK struct for their exact class.
fn query_pipe<T: Default>(file: RawHandle, class: u32) -> io::Result<T> {
    let mut result = T::default();
    let mut io_status = IoStatusBlock::default();
    let status = unsafe {
        NtQueryInformationFile(file, &mut io_status, (&mut result as *mut T).cast(),
            size_of::<T>() as u32, class)
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
    }
    if io_status.information != size_of::<T>() {
        return Err(invalid_pipe("incomplete original pipe information"));
    }
    Ok(result)
}

#[must_use = "settle the owned input pump before releasing consumer custody"]
struct InputPump {
    start: Option<mpsc::Sender<()>>,
    stop: Arc<AtomicBool>,
    worker: thread::JoinHandle<io::Result<PumpOutcome>>,
    cancel_failure: Option<io::Error>,
}

impl InputPump {
    fn stage(input: Arc<OriginalInput>, cancellation: Arc<AtomicBool>) -> io::Result<(Self, OwnedHandle)> {
        let (reader, writer) = io::pipe()?;
        let (start, begin) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new().name("wsl-vendor-input-pump".into()).spawn(move || {
            if begin.recv().is_err() {
                return Ok(PumpOutcome::Stopped);
            }
            let result = relay_input(&input, writer, &cancellation, &worker_stop);
            cancellation.store(true, Ordering::SeqCst);
            result
        })?;
        Ok((Self { start: Some(start), stop, worker, cancel_failure: None }, reader.into()))
    }

    fn start(&mut self) -> bool {
        self.start.take().is_some_and(|start| start.send(()).is_ok())
    }

    fn request_stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.start.take();
        if !self.worker.is_finished() && unsafe { CancelSynchronousIo(self.worker.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            // There may be no pending operation yet. Keep the exact handle
            // and retry until the worker has actually settled.
            if win32_code(&error) != Some(ERROR_NOT_FOUND) && !self.worker.is_finished() {
                self.cancel_failure.get_or_insert(error);
            }
        }
    }

    fn finish(mut self) -> bool {
        while !self.worker.is_finished() {
            self.request_stop();
            thread::sleep(OBSERVATION_CADENCE);
        }
        let terminal = self.worker.join();
        matches!(terminal, Ok(Ok(PumpOutcome::SourceEnded | PumpOutcome::SinkClosed | PumpOutcome::Stopped)))
            && self.cancel_failure.is_none()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PumpOutcome {
    SourceEnded,
    SinkClosed,
    Stopped,
    ObservationFailed,
}

fn relay_input(
    input: &OriginalInput, mut sink: PipeWriter, cancellation: &AtomicBool,
    stop: &AtomicBool,
) -> io::Result<PumpOutcome> {
    // A transfer chunk sizes each operation, not the cumulative stream.
    let mut chunk = [0; 8192];
    while !stop.load(Ordering::SeqCst) {
        let count = match input.read_ready(&mut chunk, cancellation) {
            Ok(InputChunk::Waiting) => {
                thread::sleep(OBSERVATION_CADENCE);
                continue;
            }
            Ok(InputChunk::End) => return Ok(PumpOutcome::SourceEnded),
            Ok(InputChunk::ObservationFailed) => return Ok(PumpOutcome::ObservationFailed),
            Ok(InputChunk::Data(count)) => count,
            Err(error) if stopped_io(stop, &error) => return Ok(PumpOutcome::Stopped),
            Err(error) => return Err(error),
        };
        if let Err(error) = sink.write_all(&chunk[..count]) {
            if is_pipe_closure(&error) {
                return Ok(PumpOutcome::SinkClosed);
            }
            if stopped_io(stop, &error) {
                return Ok(PumpOutcome::Stopped);
            }
            return Err(error);
        }
    }
    Ok(PumpOutcome::Stopped)
}

fn stopped_io(stop: &AtomicBool, error: &io::Error) -> bool {
    stop.load(Ordering::SeqCst) && win32_code(error) == Some(ERROR_OPERATION_ABORTED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::windows::io::AsHandle;
    use std::time::Duration;

    struct ProducerHold(std::rc::Rc<std::cell::Cell<bool>>);
    impl Drop for ProducerHold {
        fn drop(&mut self) { self.0.set(true); }
    }

    #[test]
    fn consumer_refuses_eof_arriving_during_successful_pre_spawn_check() {
        let (mut reader, mut writer) = io::pipe().unwrap();
        writer.write_all(b"bootstrap\n").unwrap();
        let input = OriginalInput::pin(reader.as_handle()).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let observer = InputObserver::spawn(Arc::clone(&input), Arc::clone(&cancel)).unwrap();
        let mut failure = None;
        let released = std::rc::Rc::new(std::cell::Cell::new(false));
        let pin = ProducerHold(released.clone());
        let observed = released.clone();
        let code = run_consumer(Command::new(""), None, &input, &cancel, &mut failure, pin, move || {
            assert!(!observed.get());
            drop(writer);
            Ok(())
        });
        assert!(released.get());
        assert_eq!(observer.finish_with_code(code), CANCELLED);
        assert!(cancel.load(Ordering::SeqCst));
        assert!(failure.is_none());
        let mut retained = Vec::new();
        reader.read_to_end(&mut retained).unwrap();
        assert_eq!(retained, b"bootstrap\n");
    }

    #[test]
    fn consumer_releases_its_producer_after_pre_spawn_error() {
        let (reader, _writer) = io::pipe().unwrap();
        let input = OriginalInput::pin(reader.as_handle()).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut failure = None;
        let released = std::rc::Rc::new(std::cell::Cell::new(false));
        let pin = ProducerHold(released.clone());
        let code = run_consumer(Command::new(""), None, &input, &cancel, &mut failure, pin, || {
            assert!(!released.get());
            Err("fixture pre-spawn error".into())
        });
        assert_eq!(code, PREPARATION_FAILED);
        assert!(released.get());
    }

    #[test]
    fn empty_lifetime_pipe_requires_actual_writer_close_and_latches_eof() {
        let (reader, writer) = io::pipe().unwrap();
        let input = OriginalInput::pin(reader.as_handle()).unwrap();
        assert!(input.is_open().unwrap());
        drop(writer);
        assert!(!input.is_open().unwrap());
        let cancel = Arc::new(AtomicBool::new(false));
        let mut failure = None;
        assert!(!continue_acquisition(&input, &cancel, &mut failure));
        assert!(cancel.load(Ordering::SeqCst));
        assert!(!continue_acquisition(&input, &cancel, &mut failure));
        assert!(failure.is_none());
    }

    #[test]
    fn buffered_closed_source_cancels_without_consuming_payload() {
        let (mut reader, mut writer) = io::pipe().unwrap();
        writer.write_all(b"retained-payload").unwrap();
        drop(writer);
        let input = OriginalInput::pin(reader.as_handle()).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut failure = None;
        assert!(!continue_acquisition(&input, &cancel, &mut failure));
        assert!(failure.is_none());
        assert!(cancel.load(Ordering::SeqCst));
        let mut payload = Vec::new();
        reader.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, b"retained-payload");
        assert!(!input.is_open().unwrap());
    }

    #[test]
    fn staged_pump_forwards_open_and_closed_buffered_data_in_order() {
        let (reader, mut writer) = io::pipe().unwrap();
        writer.write_all(b"bootstrap\n").unwrap();
        let input = OriginalInput::pin(reader.as_handle()).unwrap();
        assert!(input.is_open().unwrap());
        let cancel = Arc::new(AtomicBool::new(false));
        let (mut pump, sink) = InputPump::stage(Arc::clone(&input), Arc::clone(&cancel)).unwrap();
        assert_eq!(input.try_snapshot().unwrap().unwrap().available, 10);
        assert!(pump.start());
        let mut sink = std::fs::File::from(sink);
        let mut first = [0; 10];
        sink.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"bootstrap\n");
        assert!(!cancel.load(Ordering::SeqCst));
        writer.write_all(b"\0opaque\xFF").unwrap();
        drop(writer);
        let mut tail = Vec::new();
        sink.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, b"\0opaque\xFF");
        assert!(cancel.load(Ordering::SeqCst));
        assert!(pump.finish());
    }

    struct BlockedSinkFixture {
        input: Arc<OriginalInput>,
        source_reader: io::PipeReader,
        source_writer: PipeWriter,
        sink_reader: io::PipeReader,
        worker: thread::JoinHandle<io::Result<PumpOutcome>>,
        prefilled: Vec<u8>,
    }

    fn blocked_sink_fixture() -> BlockedSinkFixture {
        let (source_reader, mut source_writer) = io::pipe().unwrap();
        let input = OriginalInput::pin(source_reader.as_handle()).unwrap();
        let (sink_reader, mut sink_writer) = io::pipe().unwrap();
        let sink: FilePipeLocalInformation =
            query_pipe(sink_reader.as_raw_handle(), FILE_PIPE_LOCAL_INFORMATION).unwrap();
        assert_ne!(sink.inbound_quota, 0);
        let prefilled = vec![b'x'; sink.inbound_quota as usize];
        sink_writer.write_all(&prefilled).unwrap();
        source_writer.write_all(b"already-acquired").unwrap();
        let pump_input = Arc::clone(&input);
        let worker = thread::spawn(move || {
            relay_input(&pump_input, sink_writer, &AtomicBool::new(false), &AtomicBool::new(false))
        });
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let empty_source = matches!(input.try_snapshot(), Ok(Some(state)) if state.available == 0);
            if empty_source && !worker.is_finished() {
                break;
            }
            if worker.is_finished() || Instant::now() >= end {
                drop(sink_reader);
                drop(source_writer);
                let _ = worker.join();
                panic!("worker did not reach a saturated sink");
            }
            thread::sleep(OBSERVATION_CADENCE);
        }
        BlockedSinkFixture { input, source_reader, source_writer, sink_reader, worker, prefilled }
    }

    #[test]
    fn downstream_peer_close_during_write_is_a_typed_terminal_result() {
        let BlockedSinkFixture { input, source_reader, mut source_writer, sink_reader, worker, .. } =
            blocked_sink_fixture();
        drop(sink_reader);
        // A pending NPFS write can complete during last-reader close. The
        // next write in the same stream must observe the already closed sink.
        source_writer.write_all(b"after-sink-closed").unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while !worker.is_finished() && Instant::now() < end {
            thread::sleep(OBSERVATION_CADENCE);
        }
        if !worker.is_finished() {
            drop(source_writer);
            let _ = worker.join();
            panic!("closed downstream pipe was not observed");
        }
        let result = worker.join().unwrap().unwrap();
        assert_eq!(result, PumpOutcome::SinkClosed);
        assert!(input.is_open().unwrap());
        drop(source_writer);
        drop(source_reader);
    }

    #[test]
    fn failed_observer_keeps_the_in_flight_chunk_and_stops_further_source_reads() {
        let BlockedSinkFixture {
            input, mut source_reader, mut source_writer, mut sink_reader, worker, mut prefilled,
        } = blocked_sink_fixture();
        {
            let _guard = input.source_gate.lock().unwrap();
            input.observation_failed.store(true, Ordering::SeqCst);
        }
        source_writer.write_all(b"unread-source-tail").unwrap();
        drop(source_writer);
        let mut received = Vec::new();
        sink_reader.read_to_end(&mut received).unwrap();
        let result = worker.join().unwrap().unwrap();
        prefilled.extend_from_slice(b"already-acquired");
        assert_eq!(received, prefilled);
        assert_eq!(result, PumpOutcome::ObservationFailed);
        let mut retained = Vec::new();
        source_reader.read_to_end(&mut retained).unwrap();
        assert_eq!(retained, b"unread-source-tail");
    }

    #[test]
    fn owned_observer_cancels_while_calling_thread_performs_no_input_probes() {
        let (reader, writer) = io::pipe().unwrap();
        let input = OriginalInput::pin(reader.as_handle()).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let observer = InputObserver::spawn(input, Arc::clone(&cancel)).unwrap();
        drop(writer);
        // The bound is the actual vendor's existing stop window, not a
        // production retirement deadline. Only the observer queries the pipe.
        let end = Instant::now() + Duration::from_millis(5000);
        while !cancel.load(Ordering::SeqCst) && Instant::now() < end {
            thread::sleep(OBSERVATION_CADENCE);
        }
        let observed = cancel.load(Ordering::SeqCst);
        let result = observer.finish_with_code(0);
        assert!(observed);
        assert_eq!(result, 0);
    }
}
