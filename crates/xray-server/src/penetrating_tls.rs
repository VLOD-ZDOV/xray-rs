use std::io::{self, IoSlice, Read};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::server::TlsStream;
use xray_proxy::vless::VisionStreamIo;

const TLS_READ_CHUNK_LIMIT: usize = 8 * 1024;

pub struct CapturedStream<S> {
    stream: S,
    tls_read_limiter: TlsRecordReadLimiter,
    limiter_released: bool,
}

impl<S> CapturedStream<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            tls_read_limiter: TlsRecordReadLimiter::new(),
            limiter_released: false,
        }
    }

    pub fn release_record_alignment(&mut self) {
        self.limiter_released = true;
    }
}

struct TlsRecordReadLimiter {
    header: [u8; 5],
    header_len: usize,
    payload_remaining: usize,
}

impl TlsRecordReadLimiter {
    fn new() -> Self {
        Self {
            header: [0; 5],
            header_len: 0,
            payload_remaining: 0,
        }
    }

    fn next_limit(&self, requested: usize) -> usize {
        if self.header_len < self.header.len() {
            requested.min(self.header.len() - self.header_len)
        } else {
            requested.min(self.payload_remaining)
        }
    }

    fn observe(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }

        if self.header_len < self.header.len() {
            let len = (self.header.len() - self.header_len).min(bytes.len());
            self.header[self.header_len..self.header_len + len].copy_from_slice(&bytes[..len]);
            self.header_len += len;
            if self.header_len == self.header.len() {
                self.payload_remaining =
                    u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                if self.payload_remaining == 0 {
                    self.header_len = 0;
                }
            }
            return;
        }

        self.payload_remaining = self.payload_remaining.saturating_sub(bytes.len());
        if self.payload_remaining == 0 {
            self.header_len = 0;
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CapturedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if this.limiter_released {
            return Pin::new(&mut this.stream).poll_read(cx, output);
        }

        let limit = this
            .tls_read_limiter
            .next_limit(output.remaining())
            .min(TLS_READ_CHUNK_LIMIT);
        let unfilled = output.initialize_unfilled_to(limit);
        let mut limited = ReadBuf::new(unfilled);
        match Pin::new(&mut this.stream).poll_read(cx, &mut limited) {
            Poll::Ready(Ok(())) => {
                let filled_len = limited.filled().len();
                output.advance(filled_len);
                let filled_start = output.filled().len() - filled_len;
                let filled = &output.filled()[filled_start..];
                this.tls_read_limiter.observe(filled);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CapturedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, input)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        inputs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, inputs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

enum ServerPenetratingTlsState<S> {
    Tls {
        stream: Option<Box<TlsStream<CapturedStream<S>>>>,
        write_direct: bool,
    },
    ReadDirect {
        stream: Option<Box<TlsStream<CapturedStream<S>>>>,
        pending_plaintext: BytesMut,
    },
    Direct {
        stream: CapturedStream<S>,
        pending_plaintext: BytesMut,
    },
}

pub struct ServerPenetratingTlsStream<S> {
    state: ServerPenetratingTlsState<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ServerPenetratingTlsStream<S> {
    pub fn new(stream: TlsStream<CapturedStream<S>>) -> Self {
        Self {
            state: ServerPenetratingTlsState::Tls {
                stream: Some(Box::new(stream)),
                write_direct: false,
            },
        }
    }

    /// SNI and ALPN, which select a fallback.
    pub fn handshake_info(&self) -> crate::fallback::TlsInfo {
        let stream = match &self.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            }
            | ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                ..
            } => stream,
            ServerPenetratingTlsState::Tls { stream: None, .. }
            | ServerPenetratingTlsState::ReadDirect { stream: None, .. }
            | ServerPenetratingTlsState::Direct { .. } => return Default::default(),
        };
        let conn = stream.get_ref().1;
        crate::fallback::TlsInfo {
            vision_capable: conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
            ..crate::fallback::TlsInfo::new(
                conn.server_name().unwrap_or_default(),
                conn.alpn_protocol().unwrap_or_default(),
            )
        }
    }

    fn maybe_drop_tls(&mut self) {
        let can_drop = matches!(
            &self.state,
            ServerPenetratingTlsState::ReadDirect {
                stream: Some(tls),
                ..
            } if !tls.get_ref().1.wants_write()
        );
        if !can_drop {
            return;
        }
        let ServerPenetratingTlsState::ReadDirect {
            stream,
            pending_plaintext,
        } = &mut self.state
        else {
            return;
        };
        let Some(tls) = stream.take() else {
            return;
        };
        let pending_plaintext = std::mem::take(pending_plaintext);
        let (captured, _conn) = (*tls).into_inner();
        self.state = ServerPenetratingTlsState::Direct {
            stream: captured,
            pending_plaintext,
        };
    }

    fn ensure_read_direct(&mut self) -> io::Result<()> {
        let write_direct = match &mut self.state {
            ServerPenetratingTlsState::Tls { write_direct, .. } => *write_direct,
            ServerPenetratingTlsState::ReadDirect { .. }
            | ServerPenetratingTlsState::Direct { .. } => return Ok(()),
        };
        let ServerPenetratingTlsState::Tls { stream: tls, .. } = &mut self.state else {
            return Ok(());
        };
        let mut tls = tls
            .take()
            .ok_or_else(|| io::Error::other("TLS stream was already taken"))?;
        let mut pending_plaintext = BytesMut::new();
        let mut scratch = [0u8; 8192];

        {
            let (captured, session) = tls.as_mut().get_mut();
            loop {
                match session.reader().read(&mut scratch) {
                    Ok(0) => break,
                    Ok(len) => pending_plaintext.extend_from_slice(&scratch[..len]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error),
                }
            }
            captured.release_record_alignment();
        }

        if write_direct && !tls.get_ref().1.wants_write() {
            let (captured, _conn) = (*tls).into_inner();
            self.state = ServerPenetratingTlsState::Direct {
                stream: captured,
                pending_plaintext,
            };
        } else {
            self.state = ServerPenetratingTlsState::ReadDirect {
                stream: Some(tls),
                pending_plaintext,
            };
        }
        Ok(())
    }

    fn poll_read_direct_mode(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.ensure_read_direct()?;
        match &mut self.state {
            ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                pending_plaintext,
            } => {
                if !pending_plaintext.is_empty() {
                    let len = output.remaining().min(pending_plaintext.len());
                    output.put_slice(&pending_plaintext.split_to(len));
                    if pending_plaintext.is_empty() {
                        *pending_plaintext = BytesMut::new();
                    }
                    return Poll::Ready(Ok(()));
                }
                let (captured, _) = stream.as_mut().get_mut();
                Pin::new(captured).poll_read(cx, output)
            }
            ServerPenetratingTlsState::Direct {
                stream,
                pending_plaintext,
            } => {
                if !pending_plaintext.is_empty() {
                    let len = output.remaining().min(pending_plaintext.len());
                    output.put_slice(&pending_plaintext.split_to(len));
                    if pending_plaintext.is_empty() {
                        *pending_plaintext = BytesMut::new();
                    }
                    return Poll::Ready(Ok(()));
                }
                Pin::new(stream).poll_read(cx, output)
            }
            ServerPenetratingTlsState::ReadDirect { stream: None, .. } => {
                Poll::Ready(Err(io::Error::other("TLS stream was already taken")))
            }
            ServerPenetratingTlsState::Tls { .. } => {
                unreachable!("ensure_read_direct transitions TLS state to read-direct");
            }
        }
    }

    fn poll_write_direct_mode(
        &mut self,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let ServerPenetratingTlsState::Tls { write_direct, .. } = &mut self.state {
            *write_direct = true;
        }
        self.maybe_drop_tls();
        match &mut self.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            }
            | ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                ..
            } => {
                let (raw_stream, _) = stream.as_mut().get_mut();
                Pin::new(raw_stream).poll_write(cx, input)
            }
            ServerPenetratingTlsState::Direct { stream, .. } => {
                Pin::new(stream).poll_write(cx, input)
            }
            ServerPenetratingTlsState::Tls { stream: None, .. }
            | ServerPenetratingTlsState::ReadDirect { stream: None, .. } => {
                Poll::Ready(Err(io::Error::other("TLS stream was already taken")))
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ServerPenetratingTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            } => Pin::new(stream).poll_read(cx, output),
            ServerPenetratingTlsState::Tls { stream: None, .. } => {
                Poll::Ready(Err(io::Error::other("TLS stream was already taken")))
            }
            ServerPenetratingTlsState::ReadDirect { .. }
            | ServerPenetratingTlsState::Direct { .. } => this.poll_read_direct_mode(cx, output),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ServerPenetratingTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match &mut this.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            }
            | ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                ..
            } => Pin::new(stream).poll_write(cx, input),
            ServerPenetratingTlsState::Direct { stream, .. } => {
                Pin::new(stream).poll_write(cx, input)
            }
            ServerPenetratingTlsState::Tls { stream: None, .. }
            | ServerPenetratingTlsState::ReadDirect { stream: None, .. } => {
                Poll::Ready(Err(io::Error::other("TLS stream was already taken")))
            }
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        inputs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match &mut this.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            }
            | ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                ..
            } => Pin::new(stream).poll_write_vectored(cx, inputs),
            ServerPenetratingTlsState::Direct { stream, .. } => {
                Pin::new(stream).poll_write_vectored(cx, inputs)
            }
            ServerPenetratingTlsState::Tls { stream: None, .. }
            | ServerPenetratingTlsState::ReadDirect { stream: None, .. } => {
                Poll::Ready(Err(io::Error::other("TLS stream was already taken")))
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            }
            | ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                ..
            } => stream.is_write_vectored(),
            ServerPenetratingTlsState::Direct { stream, .. } => stream.is_write_vectored(),
            ServerPenetratingTlsState::Tls { stream: None, .. }
            | ServerPenetratingTlsState::ReadDirect { stream: None, .. } => false,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            }
            | ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                ..
            } => Pin::new(stream).poll_flush(cx),
            ServerPenetratingTlsState::Direct { stream, .. } => Pin::new(stream).poll_flush(cx),
            ServerPenetratingTlsState::Tls { stream: None, .. }
            | ServerPenetratingTlsState::ReadDirect { stream: None, .. } => {
                Poll::Ready(Err(io::Error::other("TLS stream was already taken")))
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            }
            | ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                ..
            } => Pin::new(stream).poll_shutdown(cx),
            ServerPenetratingTlsState::Direct { stream, .. } => Pin::new(stream).poll_shutdown(cx),
            ServerPenetratingTlsState::Tls { stream: None, .. }
            | ServerPenetratingTlsState::ReadDirect { stream: None, .. } => {
                Poll::Ready(Err(io::Error::other("TLS stream was already taken")))
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> VisionStreamIo for ServerPenetratingTlsStream<S> {
    fn release_record_alignment(&mut self) {
        if let ServerPenetratingTlsState::Tls {
            stream: Some(stream),
            ..
        } = &mut self.state
        {
            let (captured, _) = stream.as_mut().get_mut();
            captured.release_record_alignment();
        }
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_read_direct_mode(cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_direct_mode(cx, input)
    }

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let ServerPenetratingTlsState::Tls { write_direct, .. } = &mut this.state {
            *write_direct = true;
        }
        this.maybe_drop_tls();
        match &mut this.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            }
            | ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                ..
            } => {
                let (raw_stream, _) = stream.as_mut().get_mut();
                Pin::new(raw_stream).poll_flush(cx)
            }
            ServerPenetratingTlsState::Direct { stream, .. } => Pin::new(stream).poll_flush(cx),
            ServerPenetratingTlsState::Tls { stream: None, .. }
            | ServerPenetratingTlsState::ReadDirect { stream: None, .. } => {
                Poll::Ready(Err(io::Error::other("TLS stream was already taken")))
            }
        }
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let ServerPenetratingTlsState::Tls { write_direct, .. } = &mut this.state {
            *write_direct = true;
        }
        this.maybe_drop_tls();
        match &mut this.state {
            ServerPenetratingTlsState::Tls {
                stream: Some(stream),
                ..
            }
            | ServerPenetratingTlsState::ReadDirect {
                stream: Some(stream),
                ..
            } => {
                let (raw_stream, _) = stream.as_mut().get_mut();
                Pin::new(raw_stream).poll_shutdown(cx)
            }
            ServerPenetratingTlsState::Direct { stream, .. } => Pin::new(stream).poll_shutdown(cx),
            ServerPenetratingTlsState::Tls { stream: None, .. }
            | ServerPenetratingTlsState::ReadDirect { stream: None, .. } => {
                Poll::Ready(Err(io::Error::other("TLS stream was already taken")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_tls_pair() -> (tokio_rustls::TlsAcceptor, tokio_rustls::TlsConnector) {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["test.local".to_owned()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        (
            tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)),
            tokio_rustls::TlsConnector::from(Arc::new(client_cfg)),
        )
    }

    #[tokio::test]
    async fn drops_server_connection_when_entering_full_direct_mode() {
        let (acceptor, connector) = make_tls_pair();
        let (client_io, server_io) = tokio::io::duplex(65536);
        let domain = rustls::pki_types::ServerName::try_from("test.local").unwrap();

        let (server_res, client_res) = tokio::join!(
            acceptor.accept(CapturedStream::new(server_io)),
            connector.connect(domain, client_io),
        );
        let mut server = ServerPenetratingTlsStream::new(server_res.unwrap());
        let mut client = client_res.unwrap();

        // Client writes TLS plaintext, then server replies so client drains any NewSessionTicket.
        client.write_all(b"tls-hello").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 64];
        let n = server.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"tls-hello");

        server.write_all(b"tls-ack").await.unwrap();
        server.flush().await.unwrap();
        let mut ack = [0u8; 7];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"tls-ack");

        let (mut client_raw, _client_conn) = client.into_inner();

        // Transition read to direct, then write to direct -> ServerConnection must be dropped.
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        client_raw.write_all(b"raw-in").await.unwrap();
        let mut rbuf = ReadBuf::new(&mut buf);
        assert!(matches!(
            Pin::new(&mut server).poll_read_direct(&mut cx, &mut rbuf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rbuf.filled(), b"raw-in");
        assert!(matches!(
            server.state,
            ServerPenetratingTlsState::ReadDirect { .. }
        ));

        assert!(matches!(
            Pin::new(&mut server).poll_write_direct(&mut cx, b"raw-out"),
            Poll::Ready(Ok(7))
        ));
        assert!(matches!(
            server.state,
            ServerPenetratingTlsState::Direct { .. }
        ));
        assert_eq!(server.handshake_info().name, "");

        let mut reply = [0u8; 7];
        client_raw.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"raw-out");
    }
}
