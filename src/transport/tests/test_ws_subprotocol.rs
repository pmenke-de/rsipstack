//! The `sip` subprotocol of a WebSocket upgrade (RFC 7118 section 4.1):
//! the listener answers it only when it is one of the offered tokens.
use crate::transport::{TransportLayer, WebSocketListenerConnection};
use crate::{EndpointBuilder, Result};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

/// Upgrades a new connection with the given `Sec-WebSocket-Protocol`
/// headers and returns the subprotocol the listener answered. Written by
/// hand: a client library refuses an answer it did not offer.
async fn answered(addr: SocketAddr, offers: &[&str]) -> Result<Option<String>> {
    let mut stream = TcpStream::connect(addr).await?;
    let offers: String = offers
        .iter()
        .map(|o| format!("Sec-WebSocket-Protocol: {o}\r\n"))
        .collect();
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         {offers}\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let byte = tokio::time::timeout(Duration::from_secs(5), stream.read_u8())
            .await
            .expect("a response to the upgrade")?;
        head.push(byte);
    }
    let head = String::from_utf8(head).expect("a text head");
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    Ok(head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("sec-websocket-protocol")
            .then(|| value.trim().to_string())
    }))
}

#[tokio::test]
async fn test_only_an_offered_sip_token_is_answered() -> Result<()> {
    let addr = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
        probe.local_addr()?
    };
    let cancel = CancellationToken::new();
    let transport_layer = TransportLayer::new(cancel.clone());
    let listener = WebSocketListenerConnection::new(addr, None, false).await?;
    transport_layer.add_transport(listener.into());
    let endpoint = EndpointBuilder::new()
        .with_cancel_token(cancel.clone())
        .with_transport_layer(transport_layer)
        .build();
    tokio::spawn(async move { endpoint.serve().await });
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let sip = Some("sip".to_string());
    for offers in [
        &["sip"][..],
        &["xmpp, sip"],
        &["sip,xmpp"],
        &["xmpp", "sip"],
    ] {
        assert_eq!(answered(addr, offers).await?, sip, "{offers:?}");
    }
    // The answer must be one of the offered values (RFC 6455 section
    // 4.1): `sip` inside another token is no offer, nor is `SIP`.
    for offers in [&["sipfoo"][..], &["msrp, gossip"], &["SIP"], &["xmpp"], &[]] {
        assert_eq!(answered(addr, offers).await?, None, "{offers:?}");
    }
    cancel.cancel();
    Ok(())
}
