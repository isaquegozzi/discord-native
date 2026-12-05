//! Explicitly started Linux ScreenCast worker.
//!
//! The caller must check its authenticated media authorization and the user's
//! Share action BEFORE `CaptureWorker::start`. A valid `MediaKey` describes a
//! session, but it is not authorization to capture or to send its contents.
//! Constructing a handle never opens a device. Only the dedicated worker opens
//! the human-controlled Portal chooser and, after consent, the selected node.

use std::{
    io,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, TrySendError},
    },
    thread::{self, JoinHandle},
};

use discord_native_media::contract::{I420Frame, MediaKey, TrackKind};

use super::{
    gst_pipewire::{CaptureStop, PipeWireFrames},
    portal::{self, CaptureCancel, Cursor, PortalError},
};

pub use super::portal::Source;

fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // The capture callback is never invoked while holding a control mutex.
    // Even an unexpected panic elsewhere must not disable Stop or leak a child.
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// This describes local capture only; it never asserts that a remote viewer
/// received or authenticated a frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapturePhase {
    AwaitingConsent,
    StartingPipeWire,
    Capturing,
    Stopping,
    /// The chooser was dismissed without approving a source.
    Cancelled,
    /// Explicit stop, including stop while waiting for the chooser/read.
    Stopped,
    /// The receiver declined another frame (callback returned `false`).
    ConsumerStopped,
    Failed(CaptureFailure),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureFailure {
    Runtime,
    Portal(PortalError),
    PipeWireStart,
    PipeWireRead,
    CallbackPanicked,
    WorkerPanicked,
}

impl CapturePhase {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::Stopped | Self::ConsumerStopped | Self::Failed(_)
        )
    }
}

struct Control {
    stopping: AtomicBool,
    child_stop_dispatched: AtomicBool,
    chooser_cancel: CaptureCancel,
    pipewire_stop: Mutex<Option<CaptureStop>>,
    phase: Mutex<CapturePhase>,
}

impl Control {
    fn new() -> Self {
        Self {
            stopping: AtomicBool::new(false),
            child_stop_dispatched: AtomicBool::new(false),
            chooser_cancel: CaptureCancel::new(),
            pipewire_stop: Mutex::new(None),
            phase: Mutex::new(CapturePhase::AwaitingConsent),
        }
    }

    fn stopped(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    fn phase(&self) -> CapturePhase {
        *lock_recover(&self.phase)
    }

    fn set_running(&self, next: CapturePhase) {
        let mut phase = lock_recover(&self.phase);
        if !self.stopped() && !phase.is_terminal() {
            *phase = next;
        }
    }

    fn set_finished(&self, result: CapturePhase) {
        let mut phase = lock_recover(&self.phase);
        // A user stop must not be overwritten by an in-flight read or
        // chooser result that completed after cancellation was requested.
        *phase = if self.stopped() { CapturePhase::Stopped } else { result };
    }

    fn request_child_stop(&self, handle: CaptureStop) {
        // Exactly one kill request per capture: bounded cancellation traffic,
        // even if Stop races publication or is invoked via many clones.
        if !self.child_stop_dispatched.swap(true, Ordering::AcqRel) {
            dispatch_child_stop(handle);
        }
    }

    fn publish_pipewire_stop(&self, handle: CaptureStop) {
        {
            let mut slot = lock_recover(&self.pipewire_stop);
            *slot = Some(handle.clone());
        }
        // Publication and UI cancellation use the same mutex, and both check
        // the stop flag. Either side sees the other's work; all Child locks
        // and OS termination work happen on the cancellation service thread.
        if self.stopped() { self.request_child_stop(handle); }
    }

    fn clear_pipewire_stop(&self) {
        lock_recover(&self.pipewire_stop).take();
    }

    fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        // Wake the portal even if the user never chooses a source.
        self.chooser_cancel.stop();
        {
            let mut phase = lock_recover(&self.phase);
            if !phase.is_terminal() { *phase = CapturePhase::Stopping; }
        }
        // Never wait on Mutex<Child> here. PipeWireFrames::stop holds that
        // mutex during wait(), so doing CaptureStop::stop() on egui could
        // otherwise block indefinitely under a stalled process.
        let capture_stop = lock_recover(&self.pipewire_stop).clone();
        if let Some(stop) = capture_stop { self.request_child_stop(stop); }
    }
}

/// UI-safe, clonable cancellation handle. It owns neither a capture session
/// nor a JoinHandle, and dropping a clone never prolongs capture.
#[derive(Clone)]
pub struct CaptureHandle(Arc<Control>);

impl CaptureHandle {
    /// Idempotent cancellation of both chooser and active PipeWire child.
    pub fn stop(&self) { self.0.stop(); }

    pub fn status(&self) -> CapturePhase { self.0.phase() }
}

/// Owns exactly one ScreenCast thread. Call `reap()` in an egui update loop to
/// join only after it has exited. Drop cancels and hands unfinished joins to a
/// single background reaper instead of blocking the UI or detaching workers.
pub struct CaptureWorker {
    control: CaptureHandle,
    thread: Option<JoinHandle<()>>,
    slot: Option<CaptureSlot>,
}

impl CaptureWorker {
    /// Starts the Portal chooser ONLY because an authorized caller explicitly
    /// invoked this method. The callback runs synchronously in the one capture
    /// thread with at most one allocated I420 frame in flight; there is no frame
    /// queue. `false` means the sink cannot accept further frames and ends
    /// capture. Callbacks must return promptly so Stop can finish cleanup.
    /// Returning `true` means locally accepted, NOT transmitted to a viewer.
    pub fn start<F>(source: Source, key: MediaKey, on_frame: F) -> io::Result<Self>
    where
        F: Fn(I420Frame) -> bool + Send + 'static,
    {
        if !key.valid() || key.track != TrackKind::ScreenVideo {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ScreenCast requires a valid screen-video MediaKey",
            ));
        }
        // Reserve the one process-wide join/reap service before any capture
        // thread is launched. Failure creates no chooser or child process.
        ensure_reaper()?;
        ensure_stopper()?;
        let slot = CaptureSlot::claim()?;
        let control = CaptureHandle(Arc::new(Control::new()));
        let worker_control = Arc::clone(&control.0);
        let thread = thread::Builder::new()
            .name("native-screencast".to_owned())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    capture_loop(source, key, on_frame, &worker_control)
                }));
                worker_control.clear_pipewire_stop();
                worker_control.set_finished(match outcome {
                    Ok(phase) => phase,
                    Err(_) => CapturePhase::Failed(CaptureFailure::WorkerPanicked),
                });
            })?;
        Ok(Self { control, thread: Some(thread), slot: Some(slot) })
    }

    /// Can be called repeatedly during the chooser, an active read, or after
    /// completion. Does not join the capture thread.
    pub fn stop(&self) { self.control.stop(); }

    pub fn handle(&self) -> CaptureHandle { self.control.clone() }

    pub fn status(&self) -> CapturePhase { self.control.status() }

    /// Non-blocking poll. Returns true once the capture thread was joined.
    pub fn reap(&mut self) -> bool {
        let Some(worker) = self.thread.as_ref() else { return true };
        if !worker.is_finished() { return false; }
        if let Some(worker) = self.thread.take() {
            if worker.join().is_err() {
                self.control.0.set_finished(CapturePhase::Failed(CaptureFailure::WorkerPanicked));
            }
        }
        self.slot.take();
        true
    }
}

impl Drop for CaptureWorker {
    fn drop(&mut self) {
        self.stop();
        if !self.reap() {
            if let (Some(thread), Some(slot)) = (self.thread.take(), self.slot.take()) {
                // The shared reaper is initialized before spawn() succeeds.
                // It eventually joins the worker once chooser/read cancellation
                // has released its resources, without blocking egui.
                let task = ReapTask { thread, slot };
                if let Some(reaper) = REAPER.get() {
                    if let Err(failed) = reaper.send(task) {
                        emergency_reap(failed.0);
                    }
                } else {
                    emergency_reap(task);
                }
            }
        }
    }
}

fn portal_runtime() -> io::Result<tokio::runtime::Runtime> {
    // zbus selects Tokio while open_cancelable is running inside block_on.
    // Its connection reader must continue while the capture thread later
    // blocks on PipeWire, and until Session.Close has completed. One worker
    // is enough for this IO; CaptureSlot also bounds the number of runtimes.
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("native-portal-io")
        .enable_all()
        .build()
}

fn capture_loop<F>(source: Source, key: MediaKey, on_frame: F, control: &Control) -> CapturePhase
where
    F: Fn(I420Frame) -> bool,
{
    if control.stopped() { return CapturePhase::Stopped; }
    let runtime = match portal_runtime() {
        Ok(runtime) => runtime,
        Err(_) => return CapturePhase::Failed(CaptureFailure::Runtime),
    };
    let granted = runtime.block_on(portal::open_cancelable(
        source, Cursor::Embedded, control.chooser_cancel.receiver(),
    ));
    // Keep the runtime alive until the frames/session declared below drop.
    // Holding a runtime after block_on returns is not a nested runtime call:
    // PortalStream::stop can still run its bounded close from this thread.
    let mut grant = match granted {
        Ok(grant) => grant,
        Err(PortalError::Cancelled) if control.stopped() => return CapturePhase::Stopped,
        Err(PortalError::Cancelled) => return CapturePhase::Cancelled,
        Err(error) => return CapturePhase::Failed(CaptureFailure::Portal(error)),
    };
    if control.stopped() {
        grant.stop();
        return CapturePhase::Stopped;
    }
    control.set_running(CapturePhase::StartingPipeWire);
    let (mut frames, capture_stop) = match PipeWireFrames::start(grant, key) {
        Ok(result) => result,
        Err(_) if control.stopped() => return CapturePhase::Stopped,
        Err(_) => return CapturePhase::Failed(CaptureFailure::PipeWireStart),
    };
    control.publish_pipewire_stop(capture_stop);
    if control.stopped() {
        frames.stop();
        return CapturePhase::Stopped;
    }
    control.set_running(CapturePhase::Capturing);
    let final_phase = loop {
        if control.stopped() { break CapturePhase::Stopped; }
        let frame = match frames.next_frame() {
            Ok(frame) if !control.stopped() => frame,
            Ok(_) => break CapturePhase::Stopped,
            Err(_) if control.stopped() => break CapturePhase::Stopped,
            Err(_) => break CapturePhase::Failed(CaptureFailure::PipeWireRead),
        };
        // One synchronous callback: there is no unbounded channel, cloning of
        // pixel bytes, or producer advancing while the receiver is backlogged.
        match dispatch_frame(&on_frame, frame) {
            Ok(true) => {}
            Ok(false) => break CapturePhase::ConsumerStopped,
            Err(error) => break CapturePhase::Failed(error),
        }
    };
    frames.stop();
    final_phase
}

fn dispatch_frame<F: Fn(I420Frame) -> bool>(on_frame: &F, frame: I420Frame)
    -> Result<bool, CaptureFailure>
{
    // Do not unwind through the PipeWire reader and leave the capture phase
    // stale. The surrounding loop closes the child and Portal session before
    // publishing `CallbackPanicked` to the UI.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| on_frame(frame)))
        .map_err(|_| CaptureFailure::CallbackPanicked)
}

// CaptureWorker::Drop never performs a potentially blocking join on egui.
// An explicit, single reaper owns the JoinHandle until the thread finishes.
// Worker slots are held through background reaping so repeated start/drop
// cycles cannot accumulate an unbounded number of pending JoinHandles.
const MAX_CAPTURE_THREADS: usize = 4;
static LIVE_CAPTURE_THREADS: AtomicUsize = AtomicUsize::new(0);

struct CaptureSlot;

impl CaptureSlot {
    fn claim() -> io::Result<Self> {
        LIVE_CAPTURE_THREADS.fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < MAX_CAPTURE_THREADS).then_some(count + 1)
        }).map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "too many active ScreenCast workers"))?;
        Ok(Self)
    }
}

impl Drop for CaptureSlot {
    fn drop(&mut self) { LIVE_CAPTURE_THREADS.fetch_sub(1, Ordering::AcqRel); }
}

struct ReapTask {
    thread: JoinHandle<()>,
    slot: CaptureSlot,
}

fn emergency_reap(task: ReapTask) {
    // Normally unreachable (the reaper is persistent); keep cancellation and
    // join ownership even if the reaper thread unexpectedly died. The fallback
    // is bounded by the same four live CaptureSlot reservations.
    let pending = Arc::new(Mutex::new(Some(task)));
    let background = Arc::clone(&pending);
    if thread::Builder::new()
        .name("native-screencast-emergency-reaper".to_owned())
        .spawn(move || {
            if let Some(task) = lock_recover(&background).take() {
                let _ = task.thread.join();
                drop(task.slot);
            }
        }).is_err()
    {
        // If the OS cannot create any thread, there is no nonblocking way to
        // guarantee a join. Prefer deterministic cleanup over detached capture.
        if let Some(task) = lock_recover(&pending).take() {
            let _ = task.thread.join();
            drop(task.slot);
        }
    }
}

// Separate from the reaper: the reaper may already be waiting for a worker
// that can only exit AFTER the child is killed. Sharing one service thread
// would deadlock cancellation against joining that same capture worker.
static STOPPER: OnceLock<mpsc::SyncSender<Arc<CaptureStop>>> = OnceLock::new();
static STOPPER_INIT: Mutex<()> = Mutex::new(());
static REAPER: OnceLock<mpsc::Sender<ReapTask>> = OnceLock::new();
static REAPER_INIT: Mutex<()> = Mutex::new(());

fn ensure_stopper() -> io::Result<()> {
    if STOPPER.get().is_some() { return Ok(()); }
    let _guard = lock_recover(&STOPPER_INIT);
    if STOPPER.get().is_some() { return Ok(()); }
    // The maximum number of live workers (including those pending reap) is
    // four; each sends at most one stop request. This queue is strictly bounded.
    let (sender, receiver) = mpsc::sync_channel::<Arc<CaptureStop>>(MAX_CAPTURE_THREADS);
    let receiver = Arc::new(Mutex::new(receiver));
    // Independent kill workers are essential: one GStreamer child may be
    // stalled inside wait() with its Child mutex held. A *single* cancellation
    // thread would then block revocation of all other captures. With four
    // capture slots and four consumers, one stalled child cannot starve a
    // different child. The channel and worker pool are both bounded.
    for index in 0..MAX_CAPTURE_THREADS {
        let receiver = Arc::clone(&receiver);
        thread::Builder::new()
            .name(format!("native-screencast-stopper-{index}"))
            .spawn(move || loop {
                let next = lock_recover(&receiver).recv();
                match next {
                    Ok(stop) => stop.stop(),
                    Err(_) => break,
                }
            })?;
    }
    let _ = STOPPER.set(sender);
    Ok(())
}

fn dispatch_child_stop(handle: CaptureStop) {
    let handle = Arc::new(handle);
    let dispatched = STOPPER.get().is_some_and(|stopper| {
        match stopper.try_send(handle.clone()) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => false,
        }
    });
    if dispatched { return; }
    // Emergency fallback only: in normal operation the stopper is initialized
    // before capture starts and queue capacity >= maximum outstanding requests.
    // Keep the UI nonblocking even if the background receiver crashed.
    let fallback = handle.clone();
    if thread::Builder::new()
        .name("native-screencast-stop-fallback".to_owned())
        .spawn(move || fallback.stop()).is_err()
    {
        // Thread creation failure is an OS resource-exhaustion condition;
        // preserve cancellation rather than leaving an unstoppable child.
        handle.stop();
    }
}

fn ensure_reaper() -> io::Result<()> {
    if REAPER.get().is_some() { return Ok(()); }
    let _guard = lock_recover(&REAPER_INIT);
    if REAPER.get().is_some() { return Ok(()); }
    let (sender, receiver) = mpsc::channel::<ReapTask>();
    thread::Builder::new()
        .name("native-screencast-reaper".to_owned())
        .spawn(move || {
            let mut pending: Vec<ReapTask> = Vec::with_capacity(MAX_CAPTURE_THREADS);
            loop {
                // A blocked first worker must not strand the slots belonging
                // to later, already-finished workers. Never join a handle
                // until is_finished() says it is safe to do so.
                let received = if pending.is_empty() {
                    receiver.recv().ok()
                } else {
                    receiver.recv_timeout(std::time::Duration::from_millis(25)).ok()
                };
                if let Some(task) = received { pending.push(task); }
                let mut index = 0;
                while index < pending.len() {
                    if pending[index].thread.is_finished() {
                        let task = pending.swap_remove(index);
                        let _ = task.thread.join();
                        drop(task.slot);
                    } else {
                        index += 1;
                    }
                }
            }
        })?;
    let _ = REAPER.set(sender);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use discord_native_media::contract::{Stamp, VideoFormat};

    #[test]
    fn portal_io_progresses_between_open_and_synchronous_capture_wait(){
        let runtime=portal_runtime().unwrap();
        let (release,waiting)=tokio::sync::oneshot::channel::<()>();
        let (done,receive)=mpsc::sync_channel(1);
        runtime.block_on(async {
            tokio::spawn(async move {
                if waiting.await.is_ok(){let _=done.send(());}
            });
        });
        // Simulates the capture thread blocking in read_exact after portal
        // setup. With a current-thread runtime this task would stop running.
        release.send(()).unwrap();
        receive.recv_timeout(std::time::Duration::from_secs(2))
            .expect("portal IO must stay live outside block_on");
    }

    #[test]
    fn invalid_media_key_cannot_launch_chooser_or_device() {
        let invalid_key = MediaKey {
            room: [0; 16], call: [2; 16], generation: 1,
            sender: [3; 32], epoch: 1, track: TrackKind::ScreenVideo,
        };
        assert_eq!(
            CaptureWorker::start(Source::Monitor, invalid_key, |_| true)
                .err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput),
        );
        let audio_key = MediaKey { room: [1; 16], track: TrackKind::Microphone, ..invalid_key };
        assert_eq!(
            CaptureWorker::start(Source::Window, audio_key, |_| true)
                .err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput),
        );
    }

    #[test]
    fn cloned_cancellation_is_idempotent_without_opening_portal() {
        let control = Arc::new(Control::new());
        let handle = CaptureHandle(control.clone());
        assert_eq!(handle.status(), CapturePhase::AwaitingConsent);
        handle.clone().stop();
        handle.stop();
        assert_eq!(handle.status(), CapturePhase::Stopping);
        assert!(control.chooser_cancel.cancelled());
    }

    #[test]
    fn callback_panic_is_contained_without_opening_a_device() {
        let key = MediaKey {
            room: [1; 16], call: [2; 16], generation: 1,
            sender: [3; 32], epoch: 1, track: TrackKind::ScreenVideo,
        };
        let frame = I420Frame {
            key,
            stamp: Stamp { sequence: 0, pts_us: 0, duration_us: 33_333 },
            format: VideoFormat { width: 2, height: 2 },
            data: vec![0; 6],
        };
        assert!(frame.validate().is_ok());
        assert_eq!(
            dispatch_frame(&|_| panic!("sink has panicked"), frame.clone()),
            Err(CaptureFailure::CallbackPanicked),
        );
        assert_eq!(dispatch_frame(&|_| false, frame), Ok(false));
    }
}
