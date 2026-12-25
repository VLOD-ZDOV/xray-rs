//! Zero-copy stream relay using Linux `splice(2)`.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::future::poll_fn;
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::task::{ready, Poll};

#[cfg(target_os = "linux")]
use nix::fcntl::{OFlag, SpliceFFlags};
#[cfg(target_os = "linux")]
use tokio::io::Interest;
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;

#[cfg(target_os = "linux")]
use std::sync::Mutex;

#[cfg(target_os = "linux")]
const PIPE_CAPACITY: usize = 128 * 1024;
#[cfg(target_os = "linux")]
const MAX_POOLED_PIPES: usize = 64;

#[cfg(target_os = "linux")]
static PIPE_POOL: Mutex<Vec<Pipe>> = Mutex::new(Vec::new());

#[cfg(target_os = "linux")]
struct Pipe {
    read_fd: OwnedFd,
    write_fd: OwnedFd,
}

#[cfg(target_os = "linux")]
impl Pipe {
    fn acquire() -> io::Result<Self> {
        if let Ok(mut pool) = PIPE_POOL.lock() {
            if let Some(pipe) = pool.pop() {
                return Ok(pipe);
            }
        }
        Self::new()
    }

    fn release(self) {
        if let Ok(mut pool) = PIPE_POOL.lock() {
            if pool.len() < MAX_POOLED_PIPES {
                pool.push(self);
            }
        }
    }

    fn new() -> io::Result<Self> {
        let (read_fd, write_fd) = nix::unistd::pipe2(OFlag::O_NONBLOCK | OFlag::O_CLOEXEC)
            .map_err(|e| io::Error::from_raw_os_error(e as i32))?;
        // 128 KiB balances throughput and Linux's fs.pipe-user-pages-soft limit (64 MiB).
        let _ = nix::fcntl::fcntl(
            &write_fd,
            nix::fcntl::FcntlArg::F_SETPIPE_SZ(PIPE_CAPACITY as i32),
        );
        Ok(Self { read_fd, write_fd })
    }
}

#[cfg(target_os = "linux")]
fn is_refused(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EPERM | libc::EOPNOTSUPP)
    )
}

#[cfg(target_os = "linux")]
pub async fn splice_half(
    from: &TcpStream,
    to: &TcpStream,
    activity: &crate::vless::Activity,
    count: impl Fn(usize),
) -> io::Result<()> {
    let pipe = Pipe::acquire()?;
    let mut in_pipe = 0;

    let result = loop {
        let step = poll_fn(|cx| {
            loop {
                if in_pipe == 0 {
                    ready!(from.poll_read_ready(cx))?;
                    let fill = || {
                        nix::fcntl::splice(
                            from.as_fd(),
                            None,
                            pipe.write_fd.as_fd(),
                            None,
                            PIPE_CAPACITY,
                            SpliceFFlags::SPLICE_F_NONBLOCK | SpliceFFlags::SPLICE_F_MOVE,
                        )
                        .map_err(|e| io::Error::from_raw_os_error(e as i32))
                    };
                    match from.try_io(Interest::READABLE, fill) {
                        Ok(0) => return Poll::Ready(Ok(None)), // EOF
                        Ok(n) => in_pipe = n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(e) if is_refused(&e) => return Poll::Ready(Err(e)),
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }

                ready!(to.poll_write_ready(cx))?;
                let drain = || {
                    nix::fcntl::splice(
                        pipe.read_fd.as_fd(),
                        None,
                        to.as_fd(),
                        None,
                        in_pipe,
                        SpliceFFlags::SPLICE_F_NONBLOCK | SpliceFFlags::SPLICE_F_MOVE,
                    )
                    .map_err(|e| io::Error::from_raw_os_error(e as i32))
                };
                match to.try_io(Interest::WRITABLE, drain) {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(n) => {
                        in_pipe -= n;
                        return Poll::Ready(Ok(Some(n)));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) if is_refused(&e) => return Poll::Ready(Err(e)),
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        });

        match step.await {
            Ok(Some(n)) => {
                count(n);
                activity.touch();
            }
            Ok(None) => {
                let _ = nix::sys::socket::shutdown(
                    to.as_fd().as_raw_fd(),
                    nix::sys::socket::Shutdown::Write,
                );
                break Ok(());
            }
            Err(e) => break Err(e),
        }
    };

    // Only reuse an empty pipe so unread bytes never leak into another flow.
    if in_pipe == 0 {
        pipe.release();
    }
    result
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn splice_half_transfers_data_and_reuses_pipe() {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let a2 = l2.local_addr().unwrap();

        let (c1, s1) = tokio::join!(TcpStream::connect(a1), l1.accept());
        let (c2, s2) = tokio::join!(TcpStream::connect(a2), l2.accept());
        let mut sender = c1.unwrap();
        let from = s1.unwrap().0;
        let to = c2.unwrap();
        let mut receiver = s2.unwrap().0;

        let payload = vec![0x5Au8; 256 * 1024];
        let expected = payload.clone();
        let send_task = tokio::spawn(async move {
            sender.write_all(&payload).await.unwrap();
            sender.shutdown().await.unwrap();
        });
        let recv_task = tokio::spawn(async move {
            let mut out = Vec::new();
            receiver.read_to_end(&mut out).await.unwrap();
            out
        });

        let activity = crate::vless::Activity::new();
        let counted = AtomicUsize::new(0);
        splice_half(&from, &to, &activity, |n| {
            counted.fetch_add(n, Ordering::Relaxed);
        })
        .await
        .unwrap();
        drop(to);

        send_task.await.unwrap();
        let received = recv_task.await.unwrap();
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        assert_eq!(counted.load(Ordering::Relaxed), expected.len());
        assert!(!PIPE_POOL.lock().unwrap().is_empty());
    }
}
