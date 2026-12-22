//! Control-only Unix domain socket wire protocol with `SCM_RIGHTS` stdio FD passing.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::UnixStream;

use crate::types::{
    CommandError, CwdError, DenyReason, ExitOutcome, RequestId, StdioError, ValidatedCommand,
    ValidatedCwd, ValidatedStdio,
};

/// Wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;
/// Maximum payload length in bytes (excluding the 5-byte `[len: u32 BE][tag: u8]` header).
pub const MAX_FRAME_LEN: usize = 256 * 1024;

const HEADER_LEN: usize = 5;
const EXPECTED_STDIO_FDS: usize = 3;

/// Client-to-server frame tags.
pub const TAG_EXEC_REQUEST: u8 = 0x01;
pub const TAG_CANCEL: u8 = 0x02;

/// Server-to-client frame tags.
pub const TAG_ACCEPTED: u8 = 0x81;
pub const TAG_DENIED: u8 = 0x82;
pub const TAG_EXITED: u8 = 0x83;
pub const TAG_ERROR: u8 = 0x84;

/// Errors encoding, decoding, or transferring protocol frames and stdio FDs.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("unexpected end of stream")]
    UnexpectedEof,
    #[error("frame payload length {len} exceeds maximum {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("unexpected frame tag 0x{actual:02x} (expected 0x{expected:02x})")]
    UnexpectedTag { expected: u8, actual: u8 },
    #[error("unknown or disallowed frame tag 0x{0:02x}")]
    UnknownTag(u8),
    #[error("non-empty payload ({len} bytes) on cancel frame")]
    NonEmptyCancelPayload { len: usize },
    #[error("unsupported protocol version {actual} (expected {expected})")]
    UnsupportedVersion { expected: u8, actual: u8 },
    #[error("invalid JSON frame payload: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid working directory in exec request: {0}")]
    InvalidCwd(#[from] CwdError),
    #[error("invalid command in exec request: {0}")]
    InvalidCommand(#[from] CommandError),
    #[error("control message truncated (MSG_CTRUNC)")]
    ControlDataTruncated,
    #[error("unexpected ancillary file descriptors on continuation header chunk")]
    UnexpectedAncillaryData,
    #[error("expected {expected} stdio file descriptors, received {received}")]
    InvalidFdCount { expected: usize, received: usize },
    #[error("invalid stdio file descriptor: {0}")]
    InvalidStdio(#[from] StdioError),
    #[error("failed to encode SCM_RIGHTS ancillary buffer")]
    AncillaryEncodeFailed,
}

/// Validated execution request sent by a client along with 3 `SCM_RIGHTS` stdio FDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    pub cwd: ValidatedCwd,
    pub cmd: ValidatedCommand,
}

/// Control frames accepted from a client after the initial `ExecRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientControlFrame {
    Cancel,
}

/// Control frames sent from the broker server to a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFrame {
    Accepted {
        request_id: RequestId,
        auto_approved: bool,
    },
    Denied {
        request_id: RequestId,
        reason: DenyReason,
    },
    Exited(ExitOutcome),
    Error {
        message: String,
    },
}

#[derive(Debug, Serialize)]
struct ExecRequestWireRef<'a> {
    version: u8,
    cwd: &'a str,
    argv: Vec<&'a str>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecRequestWire {
    version: u8,
    cwd: String,
    argv: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedWire {
    request_id: RequestId,
    auto_approved: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeniedWire {
    request_id: RequestId,
    reason: DenyReason,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ExitedWire {
    Exited { code: i32 },
    Signaled { signal: i32 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorWire {
    message: String,
}

/// Send an `ExecRequest` frame with 3 `SCM_RIGHTS` stdio file descriptors
/// `[stdin, stdout, stderr]` attached to the 5-byte frame header.
pub async fn send_exec_request(
    stream: &UnixStream,
    req: &ExecRequest,
    stdio: [BorrowedFd<'_>; EXPECTED_STDIO_FDS],
) -> Result<(), ProtocolError> {
    let wire = ExecRequestWireRef {
        version: PROTOCOL_VERSION,
        cwd: req.cwd.as_str(),
        argv: req.cmd.argv_iter().collect(),
    };
    let payload = serde_json::to_vec(&wire)?;
    let header = encode_header(TAG_EXEC_REQUEST, payload.len())?;

    let mut encode_failed = false;
    let sent = stream
        .async_io(Interest::WRITABLE, || {
            let iov = [IoSlice::new(&header)];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
            let mut cmsg_buf = SendAncillaryBuffer::new(&mut space);
            if !cmsg_buf.push(SendAncillaryMessage::ScmRights(&stdio)) {
                encode_failed = true;
                return Ok(0);
            }
            retry_eintr(|| rustix::net::sendmsg(stream, &iov, &mut cmsg_buf, SendFlags::NOSIGNAL))
        })
        .await?;

    if encode_failed {
        return Err(ProtocolError::AncillaryEncodeFailed);
    }

    if sent == 0 {
        return Err(ProtocolError::Io(io::Error::new(
            io::ErrorKind::WriteZero,
            "sendmsg wrote 0 bytes",
        )));
    }

    if sent < header.len() {
        send_all_unix(stream, &header[sent..]).await?;
    }
    if !payload.is_empty() {
        send_all_unix(stream, &payload).await?;
    }

    Ok(())
}

/// Receive the initial `ExecRequest` frame and its 3 `SCM_RIGHTS` stdio FDs.
///
/// All received file descriptors have `FD_CLOEXEC` set atomically by the kernel
/// (`MSG_CMSG_CLOEXEC`) and are unconditionally drained into `OwnedFd` before
/// any error checks so no FDs can leak on malformed or truncated messages.
pub async fn recv_exec_request(
    stream: &UnixStream,
) -> Result<(ExecRequest, ValidatedStdio), ProtocolError> {
    let mut header = [0u8; HEADER_LEN];
    let mut header_read = 0usize;
    let mut received_fds: Vec<OwnedFd> = Vec::new();
    let mut chunk_index = 0usize;

    while header_read < HEADER_LEN {
        let (bytes, flags, chunk_fds) = stream
            .async_io(Interest::READABLE, || {
                let mut iov = [IoSliceMut::new(&mut header[header_read..])];
                // Allocate room for 4 FDs (3 expected + 1 sentinel) so > 3 FDs are
                // detected reliably even before MSG_CTRUNC triggers.
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
                let mut cmsg_buf = RecvAncillaryBuffer::new(&mut space);

                let msg = retry_eintr(|| {
                    rustix::net::recvmsg(stream, &mut iov, &mut cmsg_buf, RecvFlags::CMSG_CLOEXEC)
                })?;

                // CRITICAL: Unconditionally drain all received FDs into Vec<OwnedFd>
                // BEFORE inspecting MSG_CTRUNC, byte count, or header fields, because
                // RecvAncillaryBuffer does not close unread FDs on Drop.
                let mut fds = Vec::new();
                for cmsg in cmsg_buf.drain() {
                    if let RecvAncillaryMessage::ScmRights(rights) = cmsg {
                        fds.extend(rights);
                    }
                }

                Ok((msg.bytes, msg.flags, fds))
            })
            .await?;

        if flags.contains(ReturnFlags::CTRUNC) {
            return Err(ProtocolError::ControlDataTruncated);
        }
        if bytes == 0 {
            return Err(ProtocolError::UnexpectedEof);
        }

        if chunk_index == 0 {
            received_fds = chunk_fds;
        } else if !chunk_fds.is_empty() {
            return Err(ProtocolError::UnexpectedAncillaryData);
        }

        header_read += bytes;
        chunk_index += 1;
    }

    let (payload_len, tag) = decode_header(header);
    if tag != TAG_EXEC_REQUEST {
        return Err(ProtocolError::UnexpectedTag {
            expected: TAG_EXEC_REQUEST,
            actual: tag,
        });
    }
    if payload_len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            len: payload_len,
            max: MAX_FRAME_LEN,
        });
    }
    let [stdin, stdout, stderr] =
        <[OwnedFd; EXPECTED_STDIO_FDS]>::try_from(received_fds).map_err(|fds| {
            ProtocolError::InvalidFdCount {
                expected: EXPECTED_STDIO_FDS,
                received: fds.len(),
            }
        })?;
    let stdio = ValidatedStdio::try_new(stdin, stdout, stderr)?;

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        recv_exact_unix(stream, &mut payload).await?;
    }

    let wire: ExecRequestWire = serde_json::from_slice(&payload)?;
    if wire.version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion {
            expected: PROTOCOL_VERSION,
            actual: wire.version,
        });
    }

    let cwd = ValidatedCwd::try_from_str(&wire.cwd)?;
    let cmd = ValidatedCommand::try_from_argv(wire.argv)?;
    Ok((ExecRequest { cwd, cmd }, stdio))
}

/// Write a post-request client control frame (`Cancel`).
pub async fn write_client_control_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ClientControlFrame,
) -> Result<(), ProtocolError> {
    match frame {
        ClientControlFrame::Cancel => write_raw_frame(writer, TAG_CANCEL, &[]).await,
    }
}

/// Read a post-request client control frame (`Cancel`).
///
/// Returns `Ok(None)` on clean EOF at a frame boundary, and rejects truncated
/// frames, non-empty `Cancel` payloads, duplicate `ExecRequest` tags, and
/// unknown tags.
pub async fn read_client_control_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ClientControlFrame>, ProtocolError> {
    let Some((payload_len, tag)) = read_header(reader).await? else {
        return Ok(None);
    };

    match tag {
        TAG_CANCEL => {
            if payload_len != 0 {
                return Err(ProtocolError::NonEmptyCancelPayload { len: payload_len });
            }
            Ok(Some(ClientControlFrame::Cancel))
        }
        other => Err(ProtocolError::UnknownTag(other)),
    }
}

/// Write a server-to-client control frame.
pub async fn write_server_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ServerFrame,
) -> Result<(), ProtocolError> {
    let (tag, payload) = match frame {
        ServerFrame::Accepted {
            request_id,
            auto_approved,
        } => (
            TAG_ACCEPTED,
            serde_json::to_vec(&AcceptedWire {
                request_id: *request_id,
                auto_approved: *auto_approved,
            })?,
        ),
        ServerFrame::Denied { request_id, reason } => (
            TAG_DENIED,
            serde_json::to_vec(&DeniedWire {
                request_id: *request_id,
                reason: *reason,
            })?,
        ),
        ServerFrame::Exited(outcome) => {
            let wire = match *outcome {
                ExitOutcome::Exited(code) => ExitedWire::Exited { code },
                ExitOutcome::Signaled(signal) => ExitedWire::Signaled { signal },
            };
            (TAG_EXITED, serde_json::to_vec(&wire)?)
        }
        ServerFrame::Error { message } => (
            TAG_ERROR,
            serde_json::to_vec(&ErrorWire {
                message: message.clone(),
            })?,
        ),
    };

    write_raw_frame(writer, tag, &payload).await
}

/// Read a server-to-client control frame.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary. Enforces `MAX_FRAME_LEN`
/// and known tag checks before allocating the payload buffer.
pub async fn read_server_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ServerFrame>, ProtocolError> {
    let Some((payload_len, tag)) = read_header(reader).await? else {
        return Ok(None);
    };

    if !matches!(tag, TAG_ACCEPTED | TAG_DENIED | TAG_EXITED | TAG_ERROR) {
        return Err(ProtocolError::UnknownTag(tag));
    }
    if payload_len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            len: payload_len,
            max: MAX_FRAME_LEN,
        });
    }

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        read_exact_payload(reader, &mut payload).await?;
    }

    let frame = match tag {
        TAG_ACCEPTED => {
            let wire: AcceptedWire = serde_json::from_slice(&payload)?;
            ServerFrame::Accepted {
                request_id: wire.request_id,
                auto_approved: wire.auto_approved,
            }
        }
        TAG_DENIED => {
            let wire: DeniedWire = serde_json::from_slice(&payload)?;
            ServerFrame::Denied {
                request_id: wire.request_id,
                reason: wire.reason,
            }
        }
        TAG_EXITED => {
            let wire: ExitedWire = serde_json::from_slice(&payload)?;
            let outcome = match wire {
                ExitedWire::Exited { code } => ExitOutcome::Exited(code),
                ExitedWire::Signaled { signal } => ExitOutcome::Signaled(signal),
            };
            ServerFrame::Exited(outcome)
        }
        TAG_ERROR => {
            let wire: ErrorWire = serde_json::from_slice(&payload)?;
            ServerFrame::Error {
                message: wire.message,
            }
        }
        other => return Err(ProtocolError::UnknownTag(other)),
    };

    Ok(Some(frame))
}

fn encode_header(tag: u8, payload_len: usize) -> Result<[u8; HEADER_LEN], ProtocolError> {
    if payload_len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            len: payload_len,
            max: MAX_FRAME_LEN,
        });
    }
    let len_u32 = u32::try_from(payload_len).map_err(|_| ProtocolError::FrameTooLarge {
        len: payload_len,
        max: MAX_FRAME_LEN,
    })?;
    let len_bytes = len_u32.to_be_bytes();
    Ok([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3], tag])
}

fn decode_header(header: [u8; HEADER_LEN]) -> (usize, u8) {
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    (len, header[4])
}

async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    tag: u8,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    let header = encode_header(tag, payload.len())?;
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn read_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(usize, u8)>, ProtocolError> {
    let mut header = [0u8; HEADER_LEN];
    let first = reader.read(&mut header[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    read_exact_payload(reader, &mut header[1..]).await?;
    Ok(Some(decode_header(header)))
}

async fn read_exact_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), ProtocolError> {
    match reader.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Err(ProtocolError::UnexpectedEof),
        Err(err) => Err(ProtocolError::Io(err)),
    }
}

async fn send_all_unix(stream: &UnixStream, mut buf: &[u8]) -> Result<(), ProtocolError> {
    while !buf.is_empty() {
        let written = stream
            .async_io(Interest::WRITABLE, || {
                retry_eintr(|| rustix::net::send(stream, buf, SendFlags::NOSIGNAL))
            })
            .await?;
        if written == 0 {
            return Err(ProtocolError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "unix send wrote 0 bytes",
            )));
        }
        buf = &buf[written..];
    }
    Ok(())
}

async fn recv_exact_unix(stream: &UnixStream, buf: &mut [u8]) -> Result<(), ProtocolError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let (read, _) = stream
            .async_io(Interest::READABLE, || {
                retry_eintr(|| rustix::net::recv(stream, &mut buf[offset..], RecvFlags::empty()))
            })
            .await?;
        if read == 0 {
            return Err(ProtocolError::UnexpectedEof);
        }
        offset += read;
    }
    Ok(())
}

fn retry_eintr<T>(mut f: impl FnMut() -> rustix::io::Result<T>) -> io::Result<T> {
    loop {
        match f() {
            Ok(v) => return Ok(v),
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(io::Error::from(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use rustix::fs::OFlags;
    use rustix::io::FdFlags;
    use tempfile::{NamedTempFile, TempDir};

    /// Reader wrapper that delivers at most 1 byte per `poll_read` to verify
    /// incremental framing and partial-read handling.
    struct OneByteReader<R> {
        inner: R,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for OneByteReader<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut byte = [0u8; 1];
            let mut single = tokio::io::ReadBuf::new(&mut byte);
            match Pin::new(&mut self.inner).poll_read(cx, &mut single) {
                Poll::Ready(Ok(())) => {
                    buf.put_slice(single.filled());
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    fn open_dev_null(flags: OFlags) -> OwnedFd {
        rustix::fs::open(
            "/dev/null",
            flags | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap()
    }

    fn sample_exec_request() -> ExecRequest {
        ExecRequest {
            cwd: ValidatedCwd::try_from_str("/tmp").unwrap(),
            cmd: ValidatedCommand::try_from_argv(vec!["echo".to_owned(), "hello world".to_owned()])
                .unwrap(),
        }
    }

    async fn send_raw_header_with_fds(
        stream: &UnixStream,
        header: [u8; HEADER_LEN],
        fds: &[BorrowedFd<'_>],
        payload: &[u8],
    ) {
        let sent = stream
            .async_io(Interest::WRITABLE, || {
                let iov = [IoSlice::new(&header)];
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
                let mut cmsg_buf = SendAncillaryBuffer::new(&mut space);
                if !fds.is_empty() {
                    assert!(cmsg_buf.push(SendAncillaryMessage::ScmRights(fds)));
                }
                retry_eintr(|| {
                    rustix::net::sendmsg(stream, &iov, &mut cmsg_buf, SendFlags::NOSIGNAL)
                })
            })
            .await
            .unwrap();
        assert!(sent > 0);
        if sent < header.len() {
            send_all_unix(stream, &header[sent..]).await.unwrap();
        }
        if !payload.is_empty() {
            send_all_unix(stream, payload).await.unwrap();
        }
    }

    fn count_proc_fds_matching_inode(target_dev: rustix::fs::Dev, target_ino: u64) -> usize {
        let mut count = 0usize;
        for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
            let Ok(entry) = entry else {
                continue;
            };
            if let Ok(st) = rustix::fs::stat(entry.path())
                && st.st_dev == target_dev
                && st.st_ino == target_ino
            {
                count += 1;
            }
        }
        count
    }

    #[tokio::test]
    async fn exec_request_scm_rights_round_trip_cloexec_and_pipe_io() {
        let (client, server) = UnixStream::pair().unwrap();
        let (in_r, mut in_w) = std::io::pipe().unwrap();
        let (mut out_r, out_w) = std::io::pipe().unwrap();
        let (mut err_r, err_w) = std::io::pipe().unwrap();

        let req = sample_exec_request();
        let send_task = tokio::spawn({
            let req = req.clone();
            async move {
                send_exec_request(&client, &req, [in_r.as_fd(), out_w.as_fd(), err_w.as_fd()])
                    .await
                    .unwrap();
                drop((in_r, out_w, err_w));
                client
            }
        });

        let (received_req, stdio) = recv_exec_request(&server).await.unwrap();
        let _client = send_task.await.unwrap();
        assert_eq!(received_req, req);

        let (recv_in, recv_out, recv_err) = stdio.into_fds();
        for fd in [&recv_in, &recv_out, &recv_err] {
            let flags = rustix::io::fcntl_getfd(fd).unwrap();
            assert!(
                flags.contains(FdFlags::CLOEXEC),
                "received SCM_RIGHTS fd must have FD_CLOEXEC set"
            );
        }

        // Verify real binary I/O over the transferred pipe FDs
        in_w.write_all(&[0x00, 0xFF, 0x42]).unwrap();
        drop(in_w);
        let mut recv_in_file = std::fs::File::from(recv_in);
        let mut got_in = Vec::new();
        recv_in_file.read_to_end(&mut got_in).unwrap();
        assert_eq!(got_in, vec![0x00, 0xFF, 0x42]);

        let mut recv_out_file = std::fs::File::from(recv_out);
        recv_out_file.write_all(b"stdout-bytes").unwrap();
        drop(recv_out_file);
        let mut got_out = String::new();
        out_r.read_to_string(&mut got_out).unwrap();
        assert_eq!(got_out, "stdout-bytes");

        let mut recv_err_file = std::fs::File::from(recv_err);
        recv_err_file.write_all(b"stderr-bytes").unwrap();
        drop(recv_err_file);
        let mut got_err = String::new();
        err_r.read_to_string(&mut got_err).unwrap();
        assert_eq!(got_err, "stderr-bytes");
    }

    #[tokio::test]
    async fn exec_request_rejects_wrong_fd_counts_0_2_4_without_leaking() {
        let tmp = NamedTempFile::new().unwrap();
        let file = tmp.as_file();
        let st = rustix::fs::fstat(file).unwrap();
        let payload = br#"{"version":1,"cwd":"/tmp","argv":["true"]}"#;
        let header = encode_header(TAG_EXEC_REQUEST, payload.len()).unwrap();

        for count in [0usize, 2, 4] {
            assert_eq!(
                count_proc_fds_matching_inode(st.st_dev, st.st_ino),
                1,
                "baseline fd count for test inode"
            );
            let (client, server) = UnixStream::pair().unwrap();
            let fds: Vec<BorrowedFd<'_>> = (0..count).map(|_| file.as_fd()).collect();
            send_raw_header_with_fds(&client, header, &fds, payload).await;

            let err = recv_exec_request(&server).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    ProtocolError::InvalidFdCount {
                        expected: 3,
                        received
                    } if received == count
                ),
                "expected InvalidFdCount({count}), got {err:?}"
            );
            assert_eq!(
                count_proc_fds_matching_inode(st.st_dev, st.st_ino),
                1,
                "FD leak detected for count={count}"
            );
        }
    }

    #[tokio::test]
    async fn exec_request_excess_fds_triggers_msg_ctrunc_with_zero_fd_leak() {
        let tmp = NamedTempFile::new().unwrap();
        let file = tmp.as_file();
        let st = rustix::fs::fstat(file).unwrap();
        assert_eq!(count_proc_fds_matching_inode(st.st_dev, st.st_ino), 1);

        let payload = br#"{"version":1,"cwd":"/tmp","argv":["true"]}"#;
        let header = encode_header(TAG_EXEC_REQUEST, payload.len()).unwrap();

        // 8 FDs always exceeds rustix::cmsg_space!(ScmRights(4)) regardless of
        // stack alignment, deterministically triggering kernel MSG_CTRUNC.
        for _ in 0..16 {
            let (client, server) = UnixStream::pair().unwrap();
            let fds = [file.as_fd(); 8];
            send_raw_header_with_fds(&client, header, &fds, payload).await;

            let err = recv_exec_request(&server).await.unwrap_err();
            assert!(
                matches!(err, ProtocolError::ControlDataTruncated),
                "expected ControlDataTruncated (MSG_CTRUNC), got {err:?}"
            );
            assert_eq!(
                count_proc_fds_matching_inode(st.st_dev, st.st_ino),
                1,
                "leaked FD after MSG_CTRUNC"
            );
        }

        // Also test 5 FDs (which may hit InvalidFdCount or ControlDataTruncated depending
        // on stack alignment of the ancillary buffer), asserting rejection and zero FD leak.
        let (client, server) = UnixStream::pair().unwrap();
        let fds5 = [file.as_fd(); 5];
        send_raw_header_with_fds(&client, header, &fds5, payload).await;
        let err5 = recv_exec_request(&server).await.unwrap_err();
        assert!(
            matches!(
                err5,
                ProtocolError::ControlDataTruncated
                    | ProtocolError::InvalidFdCount {
                        expected: 3,
                        received: 5
                    }
            ),
            "expected rejection for 5 FDs, got {err5:?}"
        );
        assert_eq!(
            count_proc_fds_matching_inode(st.st_dev, st.st_ino),
            1,
            "leaked FD for 5 FDs"
        );

        drop(tmp);
        assert_eq!(count_proc_fds_matching_inode(st.st_dev, st.st_ino), 0);
    }

    #[tokio::test]
    async fn exec_request_rejects_invalid_stdio_fd_types() {
        // Directory FD on stdin
        let dir = TempDir::new().unwrap();
        let dir_fd = rustix::fs::open(
            dir.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let out_fd = open_dev_null(OFlags::WRONLY);
        let err_fd = open_dev_null(OFlags::WRONLY);

        let (client, server) = UnixStream::pair().unwrap();
        let req = sample_exec_request();
        send_exec_request(
            &client,
            &req,
            [dir_fd.as_fd(), out_fd.as_fd(), err_fd.as_fd()],
        )
        .await
        .unwrap();
        let err = recv_exec_request(&server).await.unwrap_err();
        assert!(matches!(err, ProtocolError::InvalidStdio(_)));

        // O_NONBLOCK FD on stdout
        let in_fd = open_dev_null(OFlags::RDONLY);
        let nb_fd = open_dev_null(OFlags::WRONLY | OFlags::NONBLOCK);
        let (client, server) = UnixStream::pair().unwrap();
        send_exec_request(
            &client,
            &req,
            [in_fd.as_fd(), nb_fd.as_fd(), err_fd.as_fd()],
        )
        .await
        .unwrap();
        let err = recv_exec_request(&server).await.unwrap_err();
        assert!(matches!(err, ProtocolError::InvalidStdio(_)));
    }

    #[tokio::test]
    async fn exec_request_rejects_oversized_version_mismatch_unknown_fields_and_bad_tag() {
        let in_fd = open_dev_null(OFlags::RDONLY);
        let out_fd = open_dev_null(OFlags::WRONLY);
        let err_fd = open_dev_null(OFlags::WRONLY);
        let fds = [in_fd.as_fd(), out_fd.as_fd(), err_fd.as_fd()];

        // 1. Oversized frame length (MAX_FRAME_LEN + 1) rejected before allocation
        let (client, server) = UnixStream::pair().unwrap();
        let oversized_len = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
        let bad_header = [
            oversized_len[0],
            oversized_len[1],
            oversized_len[2],
            oversized_len[3],
            TAG_EXEC_REQUEST,
        ];
        send_raw_header_with_fds(&client, bad_header, &fds, &[]).await;
        assert!(matches!(
            recv_exec_request(&server).await.unwrap_err(),
            ProtocolError::FrameTooLarge { len, max } if len == MAX_FRAME_LEN + 1 && max == MAX_FRAME_LEN
        ));

        // 2. Wrong tag
        let (client, server) = UnixStream::pair().unwrap();
        let header = encode_header(TAG_CANCEL, 0).unwrap();
        send_raw_header_with_fds(&client, header, &fds, &[]).await;
        assert!(matches!(
            recv_exec_request(&server).await.unwrap_err(),
            ProtocolError::UnexpectedTag {
                expected: TAG_EXEC_REQUEST,
                actual: TAG_CANCEL
            }
        ));

        // 3. Version mismatch
        let (client, server) = UnixStream::pair().unwrap();
        let payload = br#"{"version":2,"cwd":"/tmp","argv":["true"]}"#;
        let header = encode_header(TAG_EXEC_REQUEST, payload.len()).unwrap();
        send_raw_header_with_fds(&client, header, &fds, payload).await;
        assert!(matches!(
            recv_exec_request(&server).await.unwrap_err(),
            ProtocolError::UnsupportedVersion {
                expected: 1,
                actual: 2
            }
        ));

        // 4. Unknown JSON field rejected (deny_unknown_fields)
        let (client, server) = UnixStream::pair().unwrap();
        let payload = br#"{"version":1,"cwd":"/tmp","argv":["true"],"extra":true}"#;
        let header = encode_header(TAG_EXEC_REQUEST, payload.len()).unwrap();
        send_raw_header_with_fds(&client, header, &fds, payload).await;
        assert!(matches!(
            recv_exec_request(&server).await.unwrap_err(),
            ProtocolError::Json(_)
        ));
    }

    #[tokio::test]
    async fn exec_request_handles_chunked_1_byte_payload_and_truncated_eof() {
        let in_fd = open_dev_null(OFlags::RDONLY);
        let out_fd = open_dev_null(OFlags::WRONLY);
        let err_fd = open_dev_null(OFlags::WRONLY);

        // 1-byte chunked delivery of payload
        let (client, server) = UnixStream::pair().unwrap();
        let payload = br#"{"version":1,"cwd":"/tmp","argv":["echo","chunked"]}"#.to_vec();
        let header = encode_header(TAG_EXEC_REQUEST, payload.len()).unwrap();

        let sender = tokio::spawn(async move {
            let fds = [in_fd.as_fd(), out_fd.as_fd(), err_fd.as_fd()];
            send_raw_header_with_fds(&client, header, &fds, &[]).await;
            for b in &payload {
                send_all_unix(&client, std::slice::from_ref(b))
                    .await
                    .unwrap();
                tokio::task::yield_now().await;
            }
            drop((in_fd, out_fd, err_fd));
            client
        });

        let (req, _stdio) = recv_exec_request(&server).await.unwrap();
        let _client = sender.await.unwrap();
        assert_eq!(req.cmd.to_argv_vec(), vec!["echo", "chunked"]);

        // Truncated header EOF
        let (client, server) = UnixStream::pair().unwrap();
        send_all_unix(&client, &[0, 0]).await.unwrap();
        drop(client);
        assert!(matches!(
            recv_exec_request(&server).await.unwrap_err(),
            ProtocolError::UnexpectedEof
        ));

        // Clean immediate EOF before ExecRequest
        let (client, server) = UnixStream::pair().unwrap();
        drop(client);
        assert!(matches!(
            recv_exec_request(&server).await.unwrap_err(),
            ProtocolError::UnexpectedEof
        ));

        // Valid split-header SCM_RIGHTS delivery: 1 byte + 3 FDs in chunk 1,
        // followed by 4 bytes + 0 FDs in chunk 2 + payload.
        let in_fd = open_dev_null(OFlags::RDONLY);
        let out_fd = open_dev_null(OFlags::WRONLY);
        let err_fd = open_dev_null(OFlags::WRONLY);
        let (client, server) = UnixStream::pair().unwrap();
        let payload = br#"{"version":1,"cwd":"/tmp","argv":["echo","split-header"]}"#.to_vec();
        let header = encode_header(TAG_EXEC_REQUEST, payload.len()).unwrap();
        let split_sender = tokio::spawn(async move {
            let fds = [in_fd.as_fd(), out_fd.as_fd(), err_fd.as_fd()];
            client
                .async_io(Interest::WRITABLE, || {
                    let iov = [IoSlice::new(&header[..1])];
                    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
                    let mut cmsg_buf = SendAncillaryBuffer::new(&mut space);
                    assert!(cmsg_buf.push(SendAncillaryMessage::ScmRights(&fds)));
                    retry_eintr(|| {
                        rustix::net::sendmsg(&client, &iov, &mut cmsg_buf, SendFlags::NOSIGNAL)
                    })
                })
                .await
                .unwrap();
            tokio::task::yield_now().await;
            send_all_unix(&client, &header[1..]).await.unwrap();
            send_all_unix(&client, &payload).await.unwrap();
            drop((in_fd, out_fd, err_fd));
            client
        });
        let (req, _stdio) = recv_exec_request(&server).await.unwrap();
        let _client = split_sender.await.unwrap();
        assert_eq!(req.cmd.to_argv_vec(), vec!["echo", "split-header"]);

        // Extra SCM_RIGHTS arriving on a continuation header chunk rejected without leaking.
        // Linux AF_UNIX SOCK_STREAM never coalesces distinct SCM_RIGHTS control messages.
        let tmp = NamedTempFile::new().unwrap();
        let st = rustix::fs::fstat(tmp.as_file()).unwrap();
        assert_eq!(count_proc_fds_matching_inode(st.st_dev, st.st_ino), 1);

        let (client, server) = UnixStream::pair().unwrap();
        let header = encode_header(TAG_EXEC_REQUEST, 0).unwrap();
        // First chunk: 1 byte + 3 FDs; second chunk: 4 bytes + 1 extra FD
        let sender = tokio::spawn(async move {
            let fds3 = [
                tmp.as_file().as_fd(),
                tmp.as_file().as_fd(),
                tmp.as_file().as_fd(),
            ];
            client
                .async_io(Interest::WRITABLE, || {
                    let iov = [IoSlice::new(&header[..1])];
                    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
                    let mut cmsg_buf = SendAncillaryBuffer::new(&mut space);
                    assert!(cmsg_buf.push(SendAncillaryMessage::ScmRights(&fds3)));
                    retry_eintr(|| {
                        rustix::net::sendmsg(&client, &iov, &mut cmsg_buf, SendFlags::NOSIGNAL)
                    })
                })
                .await
                .unwrap();
            let fds1 = [tmp.as_file().as_fd()];
            client
                .async_io(Interest::WRITABLE, || {
                    let iov = [IoSlice::new(&header[1..])];
                    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
                    let mut cmsg_buf = SendAncillaryBuffer::new(&mut space);
                    assert!(cmsg_buf.push(SendAncillaryMessage::ScmRights(&fds1)));
                    retry_eintr(|| {
                        rustix::net::sendmsg(&client, &iov, &mut cmsg_buf, SendFlags::NOSIGNAL)
                    })
                })
                .await
                .unwrap();
            tmp
        });

        let err = recv_exec_request(&server).await.unwrap_err();
        let tmp = sender.await.unwrap();
        assert!(matches!(err, ProtocolError::UnexpectedAncillaryData));
        assert_eq!(
            count_proc_fds_matching_inode(st.st_dev, st.st_ino),
            1,
            "FD leak detected on continuation SCM_RIGHTS rejection"
        );
        drop(tmp);
    }

    #[tokio::test]
    async fn client_control_frame_cancel_and_rejections() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        write_client_control_frame(&mut client, &ClientControlFrame::Cancel)
            .await
            .unwrap();
        drop(client);

        assert_eq!(
            read_client_control_frame(&mut server).await.unwrap(),
            Some(ClientControlFrame::Cancel)
        );
        // Clean EOF at frame boundary -> Ok(None)
        assert_eq!(read_client_control_frame(&mut server).await.unwrap(), None);

        // Non-empty Cancel payload rejected
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let header = encode_header(TAG_CANCEL, 1).unwrap();
        client.write_all(&header).await.unwrap();
        client.write_all(b"x").await.unwrap();
        assert!(matches!(
            read_client_control_frame(&mut server).await.unwrap_err(),
            ProtocolError::NonEmptyCancelPayload { len: 1 }
        ));

        // Duplicate ExecRequest tag on control reader rejected
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let header = encode_header(TAG_EXEC_REQUEST, 0).unwrap();
        client.write_all(&header).await.unwrap();
        assert!(matches!(
            read_client_control_frame(&mut server).await.unwrap_err(),
            ProtocolError::UnknownTag(TAG_EXEC_REQUEST)
        ));

        // Unknown tag rejected
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let header = encode_header(0x7F, 0).unwrap();
        client.write_all(&header).await.unwrap();
        assert!(matches!(
            read_client_control_frame(&mut server).await.unwrap_err(),
            ProtocolError::UnknownTag(0x7F)
        ));

        // Truncated 1..=4 byte headers followed by EOF return UnexpectedEof
        for truncated_len in 1..=4usize {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let header = encode_header(TAG_CANCEL, 0).unwrap();
            client.write_all(&header[..truncated_len]).await.unwrap();
            drop(client);
            assert!(
                matches!(
                    read_client_control_frame(&mut server).await.unwrap_err(),
                    ProtocolError::UnexpectedEof
                ),
                "expected UnexpectedEof for truncated {truncated_len}-byte client header"
            );
        }
    }

    #[tokio::test]
    async fn server_frame_round_trips_1_byte_reads_max_len_and_errors() {
        let frames = vec![
            ServerFrame::Accepted {
                request_id: RequestId::new(7),
                auto_approved: true,
            },
            ServerFrame::Denied {
                request_id: RequestId::new(8),
                reason: DenyReason::AutoWindowExpired,
            },
            ServerFrame::Exited(ExitOutcome::Exited(42)),
            ServerFrame::Exited(ExitOutcome::Signaled(9)),
            ServerFrame::Error {
                message: "boom".to_owned(),
            },
        ];

        let (mut writer, reader) = UnixStream::pair().unwrap();
        let send_frames = frames.clone();
        let writer_task = tokio::spawn(async move {
            for frame in &send_frames {
                write_server_frame(&mut writer, frame).await.unwrap();
            }
        });

        let mut slow_reader = OneByteReader { inner: reader };
        for expected in frames {
            assert_eq!(
                read_server_frame(&mut slow_reader).await.unwrap(),
                Some(expected)
            );
        }
        writer_task.await.unwrap();
        // Clean EOF at frame boundary -> Ok(None)
        assert_eq!(read_server_frame(&mut slow_reader).await.unwrap(), None);

        // Exact MAX_FRAME_LEN boundary succeeds, MAX_FRAME_LEN + 1 fails before allocation
        let overhead = serde_json::to_vec(&ErrorWire {
            message: String::new(),
        })
        .unwrap()
        .len();
        let exact_msg = "a".repeat(MAX_FRAME_LEN - overhead);
        let exact_frame = ServerFrame::Error { message: exact_msg };
        let (mut w, mut r) = UnixStream::pair().unwrap();
        let w_task = tokio::spawn(async move {
            write_server_frame(&mut w, &exact_frame).await.unwrap();
        });
        let decoded = read_server_frame(&mut r).await.unwrap().unwrap();
        w_task.await.unwrap();
        assert!(
            matches!(decoded, ServerFrame::Error { message } if message.len() == MAX_FRAME_LEN - overhead)
        );

        // Oversized server frame rejected before allocating
        let (mut w, mut r) = UnixStream::pair().unwrap();
        let over_len = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
        w.write_all(&[
            over_len[0],
            over_len[1],
            over_len[2],
            over_len[3],
            TAG_ERROR,
        ])
        .await
        .unwrap();
        assert!(matches!(
            read_server_frame(&mut r).await.unwrap_err(),
            ProtocolError::FrameTooLarge { len, max } if len == MAX_FRAME_LEN + 1 && max == MAX_FRAME_LEN
        ));

        // Unknown JSON field in server frame rejected
        let (mut w, mut r) = UnixStream::pair().unwrap();
        let bad_json = br#"{"kind":"exited","code":0,"extra":1}"#;
        write_raw_frame(&mut w, TAG_EXITED, bad_json).await.unwrap();
        assert!(matches!(
            read_server_frame(&mut r).await.unwrap_err(),
            ProtocolError::Json(_)
        ));

        // Truncated payload returns UnexpectedEof
        let (mut w, mut r) = UnixStream::pair().unwrap();
        let header = encode_header(TAG_ERROR, 10).unwrap();
        w.write_all(&header).await.unwrap();
        w.write_all(b"1234").await.unwrap();
        drop(w);
        assert!(matches!(
            read_server_frame(&mut r).await.unwrap_err(),
            ProtocolError::UnexpectedEof
        ));

        // Truncated 1..=4 byte headers followed by EOF return UnexpectedEof
        for truncated_len in 1..=4usize {
            let (mut w, mut r) = UnixStream::pair().unwrap();
            let header = encode_header(TAG_ERROR, 0).unwrap();
            w.write_all(&header[..truncated_len]).await.unwrap();
            drop(w);
            assert!(
                matches!(
                    read_server_frame(&mut r).await.unwrap_err(),
                    ProtocolError::UnexpectedEof
                ),
                "expected UnexpectedEof for truncated {truncated_len}-byte server header"
            );
        }
    }

    #[test]
    fn exited_wire_json_format_matches_spec() {
        let exited = serde_json::to_string(&ExitedWire::Exited { code: 42 }).unwrap();
        assert_eq!(exited, r#"{"kind":"exited","code":42}"#);
        let signaled = serde_json::to_string(&ExitedWire::Signaled { signal: 9 }).unwrap();
        assert_eq!(signaled, r#"{"kind":"signaled","signal":9}"#);
    }
}
