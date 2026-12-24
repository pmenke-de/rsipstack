//! Listeners that come and go while the endpoint serves.

use crate::{
    platform::CancellationToken,
    sip::transport::Transport,
    transport::{
        udp::UdpConnection, SipAddr, SipConnection, TcpListenerConnection, TransportEvent,
        TransportLayer,
    },
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::timeout,
};

const IN_TIME: Duration = Duration::from_secs(2);

/// A layer whose endpoint has started its listeners (none yet).
async fn serving() -> TransportLayer {
    let layer = TransportLayer::new(CancellationToken::new());
    layer.serve_listens().await.unwrap();
    layer
}

fn free_addr() -> SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    probe.local_addr().unwrap()
}

/// The listeners for stream transports at `addr`.
async fn stream_listeners(addr: SocketAddr) -> Vec<SipConnection> {
    #[allow(unused_mut)]
    let mut all: Vec<SipConnection> =
        vec![TcpListenerConnection::new(addr, None).await.unwrap().into()];
    #[cfg(feature = "websocket")]
    all.push(
        crate::transport::WebSocketListenerConnection::new(addr, None, false)
            .await
            .unwrap()
            .into(),
    );
    all
}

/// Connects as soon as something listens at `addr`.
async fn connect(addr: SocketAddr) -> TcpStream {
    let attempts = async {
        loop {
            match TcpStream::connect(addr).await {
                Ok(stream) => return stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    };
    timeout(IN_TIME, attempts).await.expect("nothing listens")
}

/// Until `addr` can be bound again: its listener has closed the socket.
async fn closed(addr: SocketAddr, tcp: bool) {
    let attempts = async {
        loop {
            let bound = match tcp {
                true => std::net::TcpListener::bind(addr).map(drop),
                false => std::net::UdpSocket::bind(addr).map(drop),
            };
            if bound.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(IN_TIME, attempts).await.expect("still listening");
}

#[tokio::test]
async fn a_stream_listener_added_while_serving_accepts() {
    for listener in stream_listeners(free_addr()).await {
        let layer = serving().await;
        let addr = listener.get_addr().get_socketaddr().unwrap();
        layer.add_transport(listener);
        connect(addr).await;
        drop(layer);
        closed(addr, true).await;
    }
}

#[tokio::test]
async fn a_removed_stream_listener_stops_and_its_connections_go_on() {
    let layer = serving().await;
    let mut events = layer.inner.transport_rx.lock().take().unwrap();
    let addr = free_addr();
    let listener = SipConnection::from(TcpListenerConnection::new(addr, None).await.unwrap());
    let sip_addr = listener.get_addr().clone();
    layer.serve_transport(listener).await.unwrap();
    assert_eq!(layer.get_listen_addrs(), vec![sip_addr.clone()]);
    let mut client = connect(addr).await;
    match timeout(IN_TIME, events.recv()).await {
        Ok(Some(TransportEvent::New(_))) => {}
        other => panic!("expected the New event, got {other:?}"),
    }

    layer.del_transport(&sip_addr);

    assert!(layer.get_listen_addrs().is_empty());
    let refused = async {
        while TcpStream::connect(addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(IN_TIME, refused).await.expect("still accepting");
    let request = "OPTIONS sip:x@example.com SIP/2.0\r\n\
        Via: SIP/2.0/TCP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
        From: <sip:a@example.com>;tag=1\r\nTo: <sip:x@example.com>\r\n\
        Call-ID: 1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    tokio::io::AsyncWriteExt::write_all(&mut client, request.as_bytes())
        .await
        .unwrap();
    match timeout(IN_TIME, events.recv()).await {
        Ok(Some(TransportEvent::Incoming(..))) => {}
        other => panic!("expected the request, got {other:?}"),
    }
}

#[cfg(feature = "websocket")]
#[tokio::test]
async fn a_removed_websocket_listener_stops() {
    let layer = serving().await;
    let addr = free_addr();
    let listener = stream_listeners(addr).await.pop().unwrap();
    let sip_addr = listener.get_addr().clone();
    layer.serve_transport(listener).await.unwrap();
    layer.del_transport(&sip_addr);
    closed(addr, true).await;
}

#[tokio::test]
async fn a_udp_listener_comes_and_goes_while_serving() {
    let layer = serving().await;
    let mut events = layer.inner.transport_rx.lock().take().unwrap();
    // A token of the application must not be cancelled with the listener.
    let token = CancellationToken::new();
    let udp =
        UdpConnection::create_connection("127.0.0.1:0".parse().unwrap(), None, Some(token.clone()))
            .await
            .unwrap();
    let sip_addr = udp.get_addr().clone();
    let addr = sip_addr.get_socketaddr().unwrap();
    layer.add_transport(udp.into());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = "OPTIONS sip:x@example.com SIP/2.0\r\n\
        Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
        From: <sip:a@example.com>;tag=1\r\nTo: <sip:x@example.com>\r\n\
        Call-ID: 1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    client.send_to(request.as_bytes(), addr).await.unwrap();
    match timeout(IN_TIME, events.recv()).await {
        Ok(Some(event @ TransportEvent::Incoming(..))) => drop(event),
        other => panic!("expected the request, got {other:?}"),
    }

    layer.del_transport(&sip_addr);

    closed(addr, false).await;
    assert!(!token.is_cancelled());
}

#[tokio::test]
async fn a_listener_that_cannot_start_is_an_error_and_not_added() {
    let layer = serving().await;
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    for listener in stream_listeners(addr).await {
        layer.serve_transport(listener).await.unwrap_err();
        assert!(layer.get_listen_addrs().is_empty());
    }
    let target = SipAddr::new(Transport::Tcp, addr.into());
    drop(taken);
    let listener = TcpListenerConnection::new(addr, None).await.unwrap();
    layer.serve_transport(listener.into()).await.unwrap();
    assert_eq!(layer.get_listen_addrs(), vec![target]);
    connect(addr).await;
}
