//! Bounded PipeWire -> I420 read adapter, after portal permission was granted.
//!
//! The GStreamer pipeline is fixed and invokes /usr/bin/gst-launch-1.0 without
//! a shell. The portal's PipeWire remote FD becomes the CHILD'S stdin (fd 0),
//! not a filesystem path or an environment variable. Video enters through
//! a single stdout pipe; nothing is sent to Discord or saved to disk.
//!
//! This adapter has not been tested against a human-granted PipeWire stream
//! yet. A real capture test must verify negotiated strides/crop/format and
//! portal revocation; exact I420 framing at the requested 640x360 is an
//! explicit contract, not a demonstrated property of every compositor.

use std::{
    io::{self, Read},
    os::fd::OwnedFd,
    process::{Child, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
    time::Instant,
};

use discord_native_media::contract::{I420Frame, MediaKey, Stamp, VideoFormat};

use super::portal::PortalStream;

const GST_LAUNCH: &str = "/usr/bin/gst-launch-1.0";
pub const WIDTH: u32 = 640;
pub const HEIGHT: u32 = 360;
pub const FRAME_DURATION_US: u32 = 33_333;
pub const FRAME_BYTES: usize = WIDTH as usize * HEIGHT as usize * 3 / 2;
const KEEPALIVE_MS: u32 = 1_000;

// Both leaky queueing and drop-only rate conversion may omit frames. Counting
// outputs at 30 fps would compress a quiet second into 33 ms and make video
// fall behind the receiver's playout clock. Start at the first complete frame
// so the time spent in the chooser is not part of the media timeline.
#[derive(Default)]
struct FrameClock {
    origin: Option<Instant>,
    last_pts_us: Option<u64>,
    next_sequence: u64,
}

impl FrameClock {
    fn stamp(&mut self, now: Instant) -> io::Result<Stamp> {
        let origin = *self.origin.get_or_insert(now);
        let elapsed = now
            .checked_duration_since(origin)
            .ok_or_else(|| io::Error::other("capture clock moved backwards"))?;
        let elapsed_us =
            u64::try_from(elapsed.as_micros()).map_err(|_| io::Error::other("PTS exhausted"))?;
        let pts_us = match self.last_pts_us {
            Some(last) => elapsed_us.max(
                last.checked_add(1)
                    .ok_or_else(|| io::Error::other("PTS exhausted"))?,
            ),
            None => elapsed_us,
        };
        let sequence = self.next_sequence;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("video sequence exhausted"))?;
        self.last_pts_us = Some(pts_us);
        self.next_sequence = next_sequence;
        Ok(Stamp {
            sequence,
            pts_us,
            duration_us: FRAME_DURATION_US,
        })
    }
}

fn append_output_pipeline(process: &mut Command) {
    process.args([
        "!",
        "queue",
        "max-size-buffers=2",
        "leaky=downstream",
        "!",
        "videoconvert",
        "!",
        "videoscale",
        "!",
        "videorate",
        "drop-only=true",
        "max-rate=30",
        // An exact 30/1 cap conflicts with drop-only for sources below 30 fps.
        // Preserve sparse/variable cadence while bounding the upper rate.
        "!",
        &format!("video/x-raw,format=I420,width={WIDTH},height={HEIGHT},framerate=[0/1,30/1]"),
        "!",
        "fdsink",
        "fd=1",
        "sync=false",
    ]);
}

#[derive(Clone)]
pub struct CaptureStop {
    child: Arc<Mutex<Child>>,
}

impl CaptureStop {
    /// Idempotent and callable from the UI thread. A blocked `read_exact`
    /// wakes with EOF/Error when the child is killed.
    pub fn stop(&self) {
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }
}

/// Owns the session, child process and the only image buffer read endpoint.
pub struct PipeWireFrames {
    session: PortalStream,
    child: Arc<Mutex<Child>>,
    stdout: ChildStdout,
    clock: FrameClock,
    key: MediaKey,
}

impl PipeWireFrames {
    /// Can only be called after `portal::open` returned a *human-selected*
    /// PipeWire FD. Does not invoke another selector or request permissions.
    pub fn start(mut session: PortalStream, key: MediaKey) -> io::Result<(Self, CaptureStop)> {
        if !key.valid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Native media scope",
            ));
        }
        let node = session.node_id();
        if node == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing PipeWire node",
            ));
        }
        let fd: OwnedFd = session.take_pipewire_fd().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "PipeWire portal FD missing",
            )
        })?;
        let mut process = Command::new(GST_LAUNCH);
        process
            .arg("-q")
            .arg("pipewiresrc")
            .arg("fd=0")
            .arg(format!("path={node}"))
            .arg("do-timestamp=true")
            // Compositors may publish only changed pixels. Re-send a bounded
            // last frame during silence, but never keep doing so after the
            // portal's source disconnects. Core still authorizes every send.
            .arg(format!("keepalive-time={KEEPALIVE_MS}"))
            .arg("on-disconnect=error");
        append_output_pipeline(&mut process);
        process
            .stdin(Stdio::from(fd))
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = process.spawn()?;
        let stdout = child.stdout.take().ok_or_else(|| {
            let _ = child.kill();
            io::Error::other("GStreamer capture stdout unavailable")
        })?;
        let child = Arc::new(Mutex::new(child));
        let stop = CaptureStop {
            child: child.clone(),
        };
        Ok((
            Self {
                session,
                child,
                stdout,
                clock: FrameClock::default(),
                key,
            },
            stop,
        ))
    }

    /// Reads one exact, bounded I420 frame. This is deliberately blocking and
    /// must run outside egui. The caller owns `CaptureStop` and must call it
    /// on cancel/revoke/logout so a paused compositor cannot strand this read.
    pub fn next_frame(&mut self) -> io::Result<I420Frame> {
        let mut data = vec![0u8; FRAME_BYTES];
        self.stdout.read_exact(&mut data)?;
        let frame = I420Frame {
            key: self.key,
            stamp: self.clock.stamp(Instant::now())?,
            format: VideoFormat {
                width: WIDTH,
                height: HEIGHT,
            },
            data,
        };
        frame.validate().map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Native I420 frame: {error:?}"),
            )
        })?;
        Ok(frame)
    }

    pub fn stop(&mut self) {
        CaptureStop {
            child: self.child.clone(),
        }
        .stop();
        if let Ok(mut child) = self.child.lock() {
            let _ = child.wait();
        }
        self.session.stop();
    }
}

impl Drop for PipeWireFrames {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};

    #[test]
    fn sparse_and_dropped_frames_keep_elapsed_time_in_the_media_timeline() {
        let mut clock = FrameClock::default();
        let start = Instant::now();
        let first = clock.stamp(start).unwrap();
        assert_eq!((first.sequence, first.pts_us), (0, 0));
        let quiet = clock.stamp(start + Duration::from_secs(3)).unwrap();
        assert_eq!((quiet.sequence, quiet.pts_us), (1, 3_000_000));
        // A pair of buffered frames may be read in the same microsecond.
        let burst = clock.stamp(start + Duration::from_secs(3)).unwrap();
        assert_eq!((burst.sequence, burst.pts_us), (2, 3_000_001));
        assert_eq!(burst.duration_us, FRAME_DURATION_US);
    }

    #[test]
    fn exhausted_frame_clock_fails_instead_of_reusing_a_sequence_or_pts() {
        let start = Instant::now();
        let mut clock = FrameClock {
            next_sequence: u64::MAX,
            ..Default::default()
        };
        assert!(clock.stamp(start).is_err());
        let mut clock = FrameClock {
            last_pts_us: Some(u64::MAX),
            ..Default::default()
        };
        assert!(clock.stamp(start).is_err());
    }

    struct SyntheticChild(Child);
    impl Drop for SyntheticChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Uses only GStreamer's generated black image, never pipewiresrc, a portal,
    // a display, an account or hardware. Exercise the actual production tail,
    // including format negotiation, scaling, rate selection and stdout bytes.
    #[test]
    fn synthetic_gstreamer_handles_sparse_variable_and_fast_sources() {
        for rate in ["1/1", "0/1", "30/1", "60/1"] {
            let mut process = Command::new(GST_LAUNCH);
            process.args([
                "-q",
                "videotestsrc",
                "num-buffers=4",
                "pattern=black",
                "!",
                &format!("video/x-raw,width=1280,height=720,framerate={rate}"),
            ]);
            append_output_pipeline(&mut process);
            let mut child = SyntheticChild(
                process
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("installed GStreamer synthetic test runtime"),
            );
            let stdout = child.0.stdout.take().unwrap();
            // Drain stdout concurrently so pipe backpressure cannot prevent
            // exit. Bound both retained memory and the child's lifetime.
            let reader = thread::spawn(move || {
                let mut bytes = Vec::new();
                stdout
                    .take((FRAME_BYTES * 4 + 1) as u64)
                    .read_to_end(&mut bytes)
                    .map(|_| bytes)
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            let status = loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    break Some(status);
                }
                if Instant::now() >= deadline {
                    let _ = child.0.kill();
                    let _ = child.0.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            };
            let bytes = reader.join().unwrap().unwrap();
            assert!(
                status.is_some_and(|status| status.success()),
                "source rate {rate}"
            );
            assert!(!bytes.is_empty(), "source rate {rate} must produce a frame");
            assert!(bytes.len() <= FRAME_BYTES * 4);
            assert_eq!(bytes.len() % FRAME_BYTES, 0, "packed I420 at {rate}");
            let mut codec=discord_native_media::codec::VideoCodec::new(850_000,30).unwrap();
            let mut clock=FrameClock::default();
            let start=Instant::now();
            let key=MediaKey {room:[1;16],call:[2;16],generation:1,sender:[3;32],epoch:1,
                track:discord_native_media::contract::TrackKind::ScreenVideo};
            for (index,frame) in bytes.chunks_exact(FRAME_BYTES).enumerate() {
                let y_end = (WIDTH * HEIGHT) as usize;
                assert!(frame[..y_end].iter().all(|byte| *byte == 16));
                assert!(frame[y_end..].iter().all(|byte| *byte == 128));
                // Actual encoder, including sparse captures and same-ms bursts
                // after pipe backpressure. Never a desktop or synthetic proof
                // presented as authenticated/received media.
                let step=match rate {"1/1"=>1_000_000,"30/1"=>33_333,_=>1};
                let frame=I420Frame {key,stamp:clock.stamp(start+Duration::from_micros(index as u64*step)).unwrap(),
                    format:VideoFormat {width:WIDTH,height:HEIGHT},data:frame.to_vec()};
                let encoded=codec.encode(&frame).expect("capture cadence must remain encodable");
                assert_eq!(encoded.stamp,frame.stamp);
                assert!(!encoded.data.is_empty());
            }
        }
    }

    #[test]
    fn fixed_i420_geometry_has_exact_bounded_sizes() {
        assert_eq!(WIDTH, 640);
        assert_eq!(HEIGHT, 360);
        assert_eq!(FRAME_BYTES, 345_600);
        let format = VideoFormat {
            width: WIDTH,
            height: HEIGHT,
        };
        assert_eq!(format.i420_len().unwrap(), FRAME_BYTES);
        assert_eq!(FRAME_DURATION_US, 33_333);
    }
}
