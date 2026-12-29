//! Frames for sending protocol values over a byte stream, such as an SSH
//! session's stdin and stdout.
//!
//! A frame is a 4-byte little-endian length, then that many bytes of
//! [postcard](https://docs.rs/postcard)-encoded value. Frames are capped at
//! [`MAX_FRAME_BYTES`], so a broken or hostile peer can't make us allocate
//! without limit.

use std::fmt;
use std::io::{self, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// The largest frame either side accepts. A request carries the script,
/// which is at most 1 MiB, and replies are smaller than that.
pub const MAX_FRAME_BYTES: u32 = 4 << 20;

/// Why a frame couldn't be read.
#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    /// The peer announced a frame over [`MAX_FRAME_BYTES`].
    TooLarge(u32),
    /// The frame's bytes don't decode as the expected value, most likely
    /// because the peer runs a different version.
    Malformed(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Io(err) => write!(f, "{err}"),
            FrameError::TooLarge(len) => {
                write!(
                    f,
                    "the peer sent a {len}-byte frame, over the limit of {MAX_FRAME_BYTES}"
                )
            }
            FrameError::Malformed(why) => {
                write!(f, "the peer sent a frame that doesn't decode: {why}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(err: io::Error) -> FrameError {
        FrameError::Io(err)
    }
}

/// Encodes `value` and writes it as one frame. Doesn't flush.
pub fn write_frame<T: Serialize>(out: &mut impl Write, value: &T) -> io::Result<()> {
    let bytes = postcard::to_vec(value)
        .map_err(|err| io::Error::other(format!("encoding a frame failed: {err:?}")))?;
    let len = u32::try_from(bytes.len())
        .ok()
        .filter(|&len| len <= MAX_FRAME_BYTES)
        .ok_or_else(|| {
            io::Error::other(format!("a {}-byte frame is too large to send", bytes.len()))
        })?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(&bytes)
}

/// Reads one frame and decodes it. Returns `None` if the stream ends cleanly
/// before the frame starts.
pub fn read_frame<T: DeserializeOwned>(input: &mut impl Read) -> Result<Option<T>, FrameError> {
    let mut header = [0; 4];
    let mut filled = 0;
    while filled < header.len() {
        match input.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    let len = u32::from_le_bytes(header);
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(len));
    }
    let mut bytes = vec![0; len as usize];
    input.read_exact(&mut bytes)?;
    postcard::from_bytes(&bytes)
        .map(Some)
        .map_err(|err| FrameError::Malformed(format!("{err:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Action, Hello, Limits, Message, Reply, Request, StopReason, Value};
    use std::time::Duration;

    #[test]
    fn round_trips_frames() {
        let request = Request {
            action: Action::Run,
            source_name: "-e".to_string(),
            script: "BEGIN { printf(\"hi\\n\"); }".to_string(),
            imports: Vec::new(),
            params: vec!["10".to_string(), "x y".to_string()],
            pid: Some(42),
            command: Some("make -j4".to_string()),
            limits: Limits {
                duration: None,
                map_entries: 4096,
                max_map_memory: 64 << 20,
                max_events: 10,
                max_probes: 100,
            },
            include_self: false,
            build_ids: false,
            approved: None,
        };
        let replies = [
            Reply::Message(Message::Printf {
                format: 0,
                args: vec![Value::Int(-1), Value::Str(b"\x1b[31m".to_vec())],
            }),
            Reply::Message(Message::Finished {
                reason: StopReason::Exit,
                elapsed: Duration::from_millis(1500),
                lost_events: 0,
                dropped_events: 0,
                cut_loops: 0,
            }),
            Reply::Done,
        ];
        let mut stream = Vec::new();
        write_frame(&mut stream, &Hello { version: 1 }).unwrap();
        write_frame(&mut stream, &request).unwrap();
        for reply in &replies {
            write_frame(&mut stream, reply).unwrap();
        }
        let mut input = stream.as_slice();
        assert_eq!(
            read_frame::<Hello>(&mut input).unwrap(),
            Some(Hello { version: 1 })
        );
        assert_eq!(read_frame::<Request>(&mut input).unwrap(), Some(request));
        for reply in &replies {
            assert_eq!(
                read_frame::<Reply>(&mut input).unwrap().as_ref(),
                Some(reply)
            );
        }
        assert!(read_frame::<Reply>(&mut input).unwrap().is_none());
    }

    #[test]
    fn refuses_bad_frames() {
        let huge = (MAX_FRAME_BYTES + 1).to_le_bytes();
        assert!(matches!(
            read_frame::<Hello>(&mut huge.as_slice()),
            Err(FrameError::TooLarge(_))
        ));
        // A stream that ends partway through a header or a body.
        assert!(matches!(
            read_frame::<Hello>(&mut [1, 0].as_slice()),
            Err(FrameError::Io(_))
        ));
        assert!(matches!(
            read_frame::<Hello>(&mut [4, 0, 0, 0, 1].as_slice()),
            Err(FrameError::Io(_))
        ));
        // A frame that holds something else: an enum tag out of range.
        let mut stream = Vec::new();
        write_frame(&mut stream, &200u32).unwrap();
        assert!(matches!(
            read_frame::<Action>(&mut stream.as_slice()),
            Err(FrameError::Malformed(_))
        ));
    }

    mod props {
        use proptest::prelude::*;

        use super::*;
        use crate::protocol::strategies::{aggregate, value};

        proptest! {
            // Whatever a broken or hostile peer sends, reading it gives a
            // value or an error, never a panic.
            #[test]
            fn reads_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
                let _ = read_frame::<Reply>(&mut bytes.as_slice());
                let _ = read_frame::<Request>(&mut bytes.as_slice());
            }

            // The same, for bytes that pass the length check.
            #[test]
            fn reads_any_frame_body(body in prop::collection::vec(any::<u8>(), 0..256)) {
                let mut stream = (body.len() as u32).to_le_bytes().to_vec();
                stream.extend_from_slice(&body);
                let _ = read_frame::<Reply>(&mut stream.as_slice());
                let _ = read_frame::<Request>(&mut stream.as_slice());
            }

            #[test]
            fn round_trips_values(
                values in prop::collection::vec(value(), 0..4),
                aggregates in prop::collection::vec(aggregate(), 0..4),
            ) {
                let mut stream = Vec::new();
                write_frame(&mut stream, &values).unwrap();
                write_frame(&mut stream, &aggregates).unwrap();
                let mut input = stream.as_slice();
                prop_assert_eq!(read_frame::<Vec<Value>>(&mut input).unwrap(), Some(values));
                prop_assert_eq!(read_frame(&mut input).unwrap(), Some(aggregates));
                prop_assert!(input.is_empty());
            }

            // A stream cut anywhere inside a frame is an error, never a
            // shorter value, and cut between frames is a clean end.
            #[test]
            fn notices_cut_frames(values in prop::collection::vec(value(), 0..4), cut in any::<prop::sample::Index>()) {
                let mut stream = Vec::new();
                write_frame(&mut stream, &values).unwrap();
                let cut = cut.index(stream.len());
                let result = read_frame::<Vec<Value>>(&mut &stream[..cut]);
                if cut == 0 {
                    prop_assert!(matches!(result, Ok(None)));
                } else {
                    prop_assert!(matches!(result, Err(FrameError::Io(_))), "{:?}", result);
                }
            }
        }
    }
}
