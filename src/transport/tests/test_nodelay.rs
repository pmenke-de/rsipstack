//! `TCP_NODELAY` on every connection the stack opens or accepts.
use crate::sip::Transport;
use crate::transport::{SipAddr, SipConnection, TcpListenerConnection, TransportLayer};
use crate::{EndpointBuilder, Result};
use socket2::SockRef;
use std::net::SocketAddr;
use std::os::fd::BorrowedFd;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// `TCP_NODELAY` of this process's socket with the given addresses. A
/// connection hides its socket behind boxed halves, so the test looks for it
/// among the open file descriptors.
fn nodelay(local: SocketAddr, peer: SocketAddr) -> Option<bool> {
    (0..4096).find_map(|fd| {
        // SAFETY: only getsockname, getpeername and getsockopt are called on
        // it; they fail on a descriptor that is closed or no socket.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let socket = SockRef::from(&fd);
        let is = |addr: std::io::Result<socket2::SockAddr>, expected| {
            addr.is_ok_and(|a| a.as_socket() == Some(expected))
        };
        (is(socket.local_addr(), local) && is(socket.peer_addr(), peer))
            .then(|| socket.tcp_nodelay().ok())
            .flatten()
    })
}

fn free_addr() -> SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    probe.local_addr().expect("probe addr")
}

/// Serves `listener`, which listens on `addr`, and checks the option on the
/// server's side of a new connection.
async fn check_accepted(listener: SipConnection, addr: SocketAddr) -> Result<()> {
    let cancel = CancellationToken::new();
    let transport_layer = TransportLayer::new(cancel.clone());
    transport_layer.add_transport(listener);
    let endpoint = EndpointBuilder::new()
        .with_cancel_token(cancel.clone())
        .with_transport_layer(transport_layer)
        .build();
    tokio::spawn(async move { endpoint.serve().await });
    tokio::time::timeout(Duration::from_secs(5), async {
        let client = loop {
            match TcpStream::connect(addr).await {
                Ok(client) => break client,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        let me = client.local_addr().unwrap();
        assert_eq!(nodelay(me, addr), Some(false), "the default is Nagle");
        // The kernel completes the connection before the listener accepts it.
        while nodelay(addr, me) != Some(true) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("TCP_NODELAY on the accepted connection");
    cancel.cancel();
    Ok(())
}

#[tokio::test]
async fn test_nodelay_on_an_accepted_tcp_connection() -> Result<()> {
    let addr = free_addr();
    let listener = TcpListenerConnection::new(addr, None).await?;
    check_accepted(listener.into(), addr).await
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn test_nodelay_on_an_accepted_tls_connection() -> Result<()> {
    use crate::transport::{TlsConfig, TlsListenerConnection};
    let (cert, key) = super::test_tls_reload::generate_test_cert("localhost")?;
    let addr = free_addr();
    let config = TlsConfig {
        cert: Some(cert.into_bytes()),
        key: Some(key.into_bytes()),
        ..Default::default()
    };
    let listener = TlsListenerConnection::new(addr, None, config).await?;
    check_accepted(listener.into(), addr).await
}

#[cfg(feature = "websocket")]
#[tokio::test]
async fn test_nodelay_on_an_accepted_websocket_connection() -> Result<()> {
    let addr = free_addr();
    let listener = crate::transport::WebSocketListenerConnection::new(addr, None, false).await?;
    check_accepted(listener.into(), addr).await
}

#[tokio::test]
async fn test_nodelay_on_an_opened_tcp_connection() -> Result<()> {
    let peer = TcpListener::bind("127.0.0.1:0").await?;
    let addr = peer.local_addr()?;
    let remote = SipAddr::new(Transport::Tcp, addr.into());
    let _connection = crate::transport::tcp::TcpConnection::connect(&remote, None).await?;
    let (_accepted, me) = peer.accept().await?;
    assert_eq!(nodelay(me, addr), Some(true));
    Ok(())
}

/// The option is set before the TLS handshake, so the peer need not answer it.
#[cfg(feature = "rustls")]
#[tokio::test]
async fn test_nodelay_on_an_opened_tls_connection() -> Result<()> {
    use tokio::io::AsyncReadExt;
    let peer = TcpListener::bind("127.0.0.1:0").await?;
    let addr = peer.local_addr()?;
    let remote = SipAddr::new(Transport::Tls, addr.into());
    let connect = tokio::spawn(async move {
        crate::transport::tls::TlsConnection::connect(&remote, None, None, None).await
    });
    let (mut accepted, me) = peer.accept().await?;
    // The ClientHello is there: the connection is set up.
    accepted.read_u8().await?;
    assert_eq!(nodelay(me, addr), Some(true));
    connect.abort();
    Ok(())
}

#[cfg(feature = "websocket")]
#[tokio::test]
async fn test_nodelay_on_an_opened_websocket_connection() -> Result<()> {
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
    let peer = TcpListener::bind("127.0.0.1:0").await?;
    let addr = peer.local_addr()?;
    let accept = tokio::spawn(async move {
        let (stream, me) = peer.accept().await.unwrap();
        let ws =
            tokio_tungstenite::accept_hdr_async(stream, |_: &Request, mut response: Response| {
                let sip = "sip".parse().unwrap();
                response.headers_mut().insert("sec-websocket-protocol", sip);
                Ok(response)
            })
            .await
            .unwrap();
        (ws, me)
    });
    let remote = SipAddr::new(Transport::Ws, addr.into());
    let _connection =
        crate::transport::websocket::WebSocketConnection::connect(&remote, None).await?;
    let (_accepted, me) = accept.await.unwrap();
    assert_eq!(nodelay(me, addr), Some(true));
    Ok(())
}
