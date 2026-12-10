//! Closing a stream connection ends its read loop: the transport layer
//! retires the connection and reports `TransportEvent::Closed` at once,
//! even when the peer never answers our FIN (a peer that has vanished).

use std::time::Duration;

use tokio::{net::TcpListener, time::timeout};

use crate::{
    platform::CancellationToken,
    sip::transport::Transport,
    transport::{tcp::TcpConnection, SipAddr, SipConnection, TransportEvent, TransportLayer},
};

/// A peer that accepts one connection and holds it without reading,
/// writing or closing, so our FIN is never answered.
async fn silent_peer() -> SipAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (_sock, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    SipAddr::new(Transport::Tcp, addr.into())
}

/// A served connection to a silent peer, with the layer's event receiver.
async fn served_connection(
    tl: &TransportLayer,
) -> (
    SipConnection,
    crate::transport::connection::TransportReceiver,
) {
    // No idle timeout: only the close may end the read loop.
    tl.set_stream_idle_timeout(Duration::ZERO);
    let mut rx = tl.inner.transport_rx.lock().take().unwrap();
    let remote = silent_peer().await;
    let conn = TcpConnection::connect(&remote, Some(tl.inner.cancel_token.child_token()))
        .await
        .unwrap();
    let conn = SipConnection::Tcp(conn);
    // Adding a connection also starts its read loop.
    tl.add_connection(conn.clone());
    match timeout(Duration::from_secs(2), rx.recv()).await {
        Ok(Some(TransportEvent::New(_))) => {}
        other => panic!("expected the New event, got {other:?}"),
    }
    (conn, rx)
}

async fn expect_closed(rx: &mut crate::transport::connection::TransportReceiver) {
    match timeout(Duration::from_secs(2), rx.recv()).await {
        Ok(Some(TransportEvent::Closed(_))) => {}
        Ok(other) => panic!("expected the Closed event, got {other:?}"),
        Err(_) => panic!("the read loop did not end: no Closed event within 2 s"),
    }
}

#[tokio::test]
async fn close_ends_the_read_loop() {
    let tl = TransportLayer::new(CancellationToken::new());
    let (conn, mut rx) = served_connection(&tl).await;
    assert_eq!(tl.connections_count(), 1);

    conn.close().await.unwrap();

    expect_closed(&mut rx).await;
    assert_eq!(
        tl.connections_count(),
        0,
        "a closed connection stays in the connection table"
    );
}

#[tokio::test]
async fn cancelling_the_connection_token_ends_the_read_loop() {
    let tl = TransportLayer::new(CancellationToken::new());
    let (conn, mut rx) = served_connection(&tl).await;

    conn.cancel_token().unwrap().cancel();

    expect_closed(&mut rx).await;
    assert_eq!(tl.connections_count(), 0);
    assert!(
        !tl.inner.cancel_token.is_cancelled(),
        "the layer must keep running"
    );
}
