//! RFC 3261 §§7.3.1, 18.3 and 25.1: message boundaries and Content-Length.
use crate::sip::{HeadersExt, Request, Response, SipMessage, StatusCode};
use crate::transport::{
    stream::{SipCodec, SipCodecType},
    udp::UdpConnection,
    TransportEvent,
};
use bytes::BytesMut;
use tokio::sync::mpsc::unbounded_channel;
use tokio::time::{timeout, Duration};
use tokio_util::codec::Decoder;

fn wire(start: &str, via: &str, length: &str, body: &[u8]) -> Vec<u8> {
    let method = if start.starts_with("SIP/") {
        "INVITE"
    } else {
        start.split_whitespace().next().unwrap()
    };
    let mut bytes = format!("{start}\r\nVia: SIP/2.0/UDP {via};branch=z9hG4bK-framing\r\nFrom: <sip:a@example.com>;tag=a\r\nTo: <sip:b@example.com>\r\nCall-ID: framing\r\nCSeq: 1 {method}\r\nContent-Type: application/sdp\r\n{length}\r\n").into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
fn packet(response: bool, length: &str, body: &[u8]) -> Vec<u8> {
    wire(
        if response {
            "SIP/2.0 200 OK"
        } else {
            "INVITE sip:b@example.com SIP/2.0"
        },
        "127.0.0.1:5060",
        length,
        body,
    )
}
fn body(message: SipMessage) -> Vec<u8> {
    match message {
        SipMessage::Request(r) => r.body,
        SipMessage::Response(r) => r.body,
    }
}
#[test]
fn datagram_without_length_preserves_all_octets() {
    for response in [false, true] {
        let bytes = packet(response, "", b"v=0\r\n\xff\0");
        assert_eq!(
            body(SipMessage::try_from(bytes.as_slice()).unwrap()),
            b"v=0\r\n\xff\0"
        );
    }
}
#[test]
fn request_and_response_conversions_preserve_missing_length_body() {
    assert_eq!(
        Request::try_from(packet(false, "", b"abc")).unwrap().body,
        b"abc"
    );
    assert_eq!(
        Response::try_from(packet(true, "", b"abc")).unwrap().body,
        b"abc"
    );
}
#[test]
fn truncated_datagram_is_rejected() {
    for response in [false, true] {
        for bytes in [b"".as_slice(), b"ab"] {
            assert!(
                SipMessage::try_from(packet(response, "Content-Length: 3\r\n", bytes)).is_err()
            );
        }
    }
}
#[test]
fn invalid_lengths_are_rejected() {
    for response in [false, true] {
        for value in [
            "",
            "xyz",
            "-1",
            "+3",
            "3 0",
            "3,3",
            "9999999999999999999999999999999999999",
        ] {
            assert!(
                SipMessage::try_from(packet(
                    response,
                    &format!("Content-Length: {value}\r\n"),
                    b"abc"
                ))
                .is_err(),
                "accepted {value:?}"
            );
        }
    }
}
#[test]
fn duplicate_lengths_are_rejected_including_compact_alias() {
    for length in [
        "Content-Length: 3\r\nContent-Length: 3\r\n",
        "Content-Length: 3\r\nl: 2\r\n",
        "l: 0\r\nL: 0\r\n",
    ] {
        assert!(SipMessage::try_from(packet(false, length, b"abc")).is_err());
    }
}
#[test]
fn explicit_length_discards_only_trailing_octets() {
    for response in [false, true] {
        for (length, expected) in [
            ("Content-Length: 0\r\n", b"".as_slice()),
            ("Content-Length: 2\r\n", b"\xff\0"),
            ("l: 003\r\n", b"\xff\0a"),
            ("cOnTeNt-LeNgTh \t: \r\n\t3\r\n", b"\xff\0a"),
        ] {
            assert_eq!(
                body(SipMessage::try_from(packet(response, length, b"\xff\0abc")).unwrap()),
                expected
            );
        }
    }
}
#[test]
fn stream_requires_valid_single_length() {
    for length in [
        "",
        "Content-Length: -1\r\n",
        "Content-Length: +3\r\n",
        "Content-Length: 3\r\nl: 3\r\n",
        "Content-Length: 3\r\nContent-Length: 3\r\n",
    ] {
        let mut bytes = BytesMut::from(packet(false, length, b"abc").as_slice());
        assert!(SipCodec::new().decode(&mut bytes).is_err());
    }
}
#[test]
fn stream_waits_for_body_and_preserves_next_message() {
    let mut codec = SipCodec::new();
    let mut bytes =
        BytesMut::from(packet(false, "Content-Length \t: \r\n\t3\r\n", b"a").as_slice());
    assert!(codec.decode(&mut bytes).unwrap().is_none());
    bytes.extend_from_slice(b"bc");
    let next = packet(true, "l: 0\r\n", b"");
    bytes.extend_from_slice(&next);
    let Some(SipCodecType::Message(message)) = codec.decode(&mut bytes).unwrap() else {
        panic!("missing message")
    };
    assert_eq!(body(message), b"abc");
    assert_eq!(bytes.as_ref(), next);
    assert!(codec.decode(&mut bytes).unwrap().is_some());
    assert!(bytes.is_empty());
}
#[test]
fn stream_rejects_length_overflow_without_panicking() {
    let mut bytes = BytesMut::from(
        packet(false, &format!("Content-Length: {}\r\n", usize::MAX), b"").as_slice(),
    );
    assert!(SipCodec::new().decode(&mut bytes).is_err());
}

async fn malformed_udp(start: &str, length: &str, expect_response: bool, rport: bool) {
    let server = UdpConnection::create_connection("127.0.0.1:0".parse().unwrap(), None, None)
        .await
        .unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (sender, mut incoming) = unbounded_channel();
    let server_addr = server.get_addr().get_socketaddr().unwrap();
    let via = format!(
        "{}{}",
        peer.local_addr().unwrap(),
        if rport { ";rport" } else { "" }
    );
    let invalid = wire(start, &via, length, b"ab");
    let check = async {
        peer.send_to(&invalid, server_addr).await.unwrap();
        peer.send_to(&packet(false, "", b"barrier"), server_addr)
            .await
            .unwrap();
        let Some(TransportEvent::Incoming(message, _, _)) = incoming.recv().await else {
            panic!("no incoming message")
        };
        assert_eq!(
            body(message),
            b"barrier",
            "malformed packet reached application"
        );
        let mut buf = [0; 4096];
        if expect_response {
            let (n, _) = peer.recv_from(&mut buf).await.unwrap();
            let response = Response::try_from(&buf[..n]).unwrap();
            assert_eq!(response.status_code, StatusCode::BadRequest);
            assert_eq!(response.cseq_header().unwrap().value(), "1 INVITE");
            assert!(response.body.is_empty());
            let tag = response.to_header().unwrap().tag().unwrap().unwrap();
            assert_eq!(
                response.via_header().unwrap().value().contains("rport="),
                rport
            );
            peer.send_to(&invalid, server_addr).await.unwrap();
            let (n, _) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(
                Response::try_from(&buf[..n])
                    .unwrap()
                    .to_header()
                    .unwrap()
                    .tag()
                    .unwrap(),
                Some(tag)
            );
        } else {
            assert!(timeout(Duration::from_millis(30), peer.recv_from(&mut buf))
                .await
                .is_err());
        }
    };
    timeout(Duration::from_secs(2), async {
        tokio::select! { _ = server.serve_loop(sender) => panic!("server stopped"), _ = check => {} }
    }).await.unwrap();
}
#[tokio::test]
async fn udp_truncated_request_gets_400() {
    for rport in [false, true] {
        malformed_udp(
            "INVITE sip:b@example.com SIP/2.0",
            "Content-Length: 3\r\n",
            true,
            rport,
        )
        .await;
    }
}
#[tokio::test]
async fn udp_invalid_length_gets_400() {
    malformed_udp(
        "INVITE sip:b@example.com SIP/2.0",
        "Content-Length: xyz\r\n",
        true,
        true,
    )
    .await;
}

#[tokio::test]
async fn udp_duplicate_length_gets_400() {
    // RFC 4475 §3.3.9 (mcl01): a datagram with multiple Content-Length headers
    // must be rejected, and the receiver can answer 400 from its header block.
    for length in [
        "Content-Length: 2\r\nContent-Length: 2\r\n",
        "Content-Length: 2\r\nl: 2\r\n",
    ] {
        malformed_udp("INVITE sip:b@example.com SIP/2.0", length, true, true).await;
    }
}
#[tokio::test]
async fn udp_invalid_header_value_gets_400() {
    // A well-framed request whose other headers are out of grammar is
    // rejected by the parser too, and answered like a framing error.
    for header in [
        "Expires: soon\r\n",
        "Max-Forwards: many\r\n",
        "Contact: <>\r\n",
    ] {
        malformed_udp(
            "INVITE sip:b@example.com SIP/2.0",
            &format!("{header}Content-Length: 2\r\n"),
            true,
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn udp_truncated_response_is_silently_discarded() {
    malformed_udp("SIP/2.0 200 OK", "Content-Length: 3\r\n", false, true).await;
}
#[tokio::test]
async fn udp_malformed_ack_never_gets_response() {
    malformed_udp(
        "ACK sip:b@example.com SIP/2.0",
        "Content-Length: 3\r\n",
        false,
        true,
    )
    .await;
}

#[tokio::test]
async fn udp_malformed_cancel_never_gets_stateless_response() {
    malformed_udp(
        "CANCEL sip:b@example.com SIP/2.0",
        "Content-Length: 3\r\n",
        false,
        true,
    )
    .await;
}

/// Sends `invalid` over `stream` and, in the same segment, a valid request
/// and a keepalive ping. Only the valid request may reach the application;
/// what the peer reads before the pong is the response to `invalid`.
async fn malformed_stream<S>(
    stream: &mut S,
    incoming: &mut tokio::sync::mpsc::UnboundedReceiver<TransportEvent>,
    invalid: &[u8],
) -> Option<Response>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut bytes = invalid.to_vec();
    bytes.extend_from_slice(&packet(false, "Content-Length: 7\r\n", b"barrier"));
    bytes.extend_from_slice(b"\r\n\r\n");
    stream.write_all(&bytes).await.unwrap();
    let Some(TransportEvent::Incoming(message, _, _)) = incoming.recv().await else {
        panic!("no incoming message")
    };
    assert_eq!(
        body(message),
        b"barrier",
        "malformed message reached application"
    );
    let mut read = Vec::new();
    while read != b"\r\n" && !read.ends_with(b"\r\n\r\n\r\n") {
        read.push(stream.read_u8().await.unwrap());
    }
    read.truncate(read.len() - 2);
    (!read.is_empty()).then(|| Response::try_from(read).unwrap())
}

/// A TCP connection to a served [`TcpConnection`].
///
/// [`TcpConnection`]: crate::transport::tcp::TcpConnection
async fn tcp_pair() -> (
    tokio::net::TcpStream,
    tokio::sync::mpsc::UnboundedReceiver<TransportEvent>,
    tokio::task::JoinHandle<crate::Result<()>>,
) {
    use crate::transport::{stream::StreamConnection, tcp::TcpConnection, SipAddr};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let local = SipAddr::new(crate::sip::Transport::Tcp, addr.into());
    let server = TcpConnection::from_stream(accepted, local, None).unwrap();
    let (sender, incoming) = unbounded_channel();
    let serve = tokio::spawn(async move { server.serve_loop(sender, Duration::ZERO).await });
    (peer, incoming, serve)
}

fn assert_bad_request(response: &Response) {
    assert_eq!(response.status_code, StatusCode::BadRequest);
    assert_eq!(response.cseq_header().unwrap().value(), "1 INVITE");
    assert_eq!(response.call_id_header().unwrap().value(), "framing");
    assert!(response.to_header().unwrap().tag().unwrap().is_some());
}

#[tokio::test]
async fn tcp_invalid_header_value_gets_400_and_the_connection_goes_on() {
    timeout(Duration::from_secs(5), async {
        let (mut peer, mut incoming, _serve) = tcp_pair().await;
        let port = peer.local_addr().unwrap().port();
        for header in [
            "Expires: soon\r\n",
            "Max-Forwards: many\r\n",
            "Contact: <>\r\n",
            "Date: yesterday\r\n",
        ] {
            for rport in [false, true] {
                let invalid = wire(
                    "INVITE sip:b@example.com SIP/2.0",
                    if rport {
                        "192.0.2.1:5060;rport"
                    } else {
                        "192.0.2.1:5060"
                    },
                    &format!("{header}Content-Length: 2\r\n"),
                    b"ab",
                );
                let first = malformed_stream(&mut peer, &mut incoming, &invalid)
                    .await
                    .expect("no response");
                assert_bad_request(&first);
                let via = first.via_header().unwrap().value().to_string();
                assert!(via.contains("received=127.0.0.1"), "{via}");
                assert_eq!(via.contains(&format!("rport={port}")), rport, "{via}");
                // RFC 3261 §8.2.7: the same To tag for the same request.
                let second = malformed_stream(&mut peer, &mut incoming, &invalid)
                    .await
                    .expect("no response");
                assert_eq!(
                    first.to_header().unwrap().value(),
                    second.to_header().unwrap().value()
                );
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_malformed_message_without_response_is_dropped() {
    timeout(Duration::from_secs(5), async {
        let (mut peer, mut incoming, _serve) = tcp_pair().await;
        let invalid = "Expires: soon\r\nContent-Length: 2\r\n";
        for start in [
            "SIP/2.0 200 OK",
            "ACK sip:b@example.com SIP/2.0",
            "CANCEL sip:b@example.com SIP/2.0",
        ] {
            let message = wire(start, "127.0.0.1:5060", invalid, b"ab");
            let response = malformed_stream(&mut peer, &mut incoming, &message).await;
            assert!(response.is_none(), "{start} was answered");
        }
        // Requests the 400 cannot be built for: without a Via, and with an
        // unusable CSeq.
        for message in [
            "OPTIONS sip:b@example.com SIP/2.0\r\nContent-Length: 2\r\n\r\nab",
            "OPTIONS sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1;branch=z9hG4bK-1\r\nFrom: <sip:a@example.com>;tag=a\r\nTo: <sip:b@example.com>\r\nCall-ID: framing\r\nCSeq: one OPTIONS\r\nContent-Length: 2\r\n\r\nab",
        ] {
            let response = malformed_stream(&mut peer, &mut incoming, message.as_bytes()).await;
            assert!(response.is_none(), "answered: {message}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_invalid_framing_ends_the_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for length in [
        "Expires: soon\r\nContent-Length: xyz\r\n",
        "Expires: soon\r\nContent-Length: 2\r\nl: 3\r\n",
        "Expires: soon\r\nContent-Length: 65536\r\n",
        "Expires: soon\r\n",
    ] {
        timeout(Duration::from_secs(5), async {
            let (mut peer, mut incoming, serve) = tcp_pair().await;
            peer.write_all(&packet(false, length, b"ab")).await.unwrap();
            assert!(serve.await.unwrap().is_err(), "{length:?}");
            assert!(incoming.recv().await.is_none());
            let mut read = Vec::new();
            peer.read_to_end(&mut read).await.ok();
            assert!(read.is_empty(), "answered: {length:?}");
        })
        .await
        .unwrap();
    }
}

#[test]
fn stream_decoder_skips_a_message_with_an_invalid_header_value() {
    let mut codec = SipCodec::new();
    let mut bytes =
        BytesMut::from(packet(false, "Expires: soon\r\nContent-Length: 3\r\n", b"a").as_slice());
    assert!(codec.decode(&mut bytes).unwrap().is_none());
    bytes.extend_from_slice(b"bc");
    let next = packet(true, "l: 0\r\n", b"");
    bytes.extend_from_slice(&next);
    assert!(codec.decode(&mut bytes).is_err());
    assert_eq!(bytes.as_ref(), next);
    assert!(codec.decode(&mut bytes).unwrap().is_some());
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn tls_invalid_header_value_gets_400_and_the_connection_goes_on() {
    use super::test_tls_reload::generate_test_cert;
    use crate::transport::{stream::StreamConnection, tls::TlsConnection, SipAddr};
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        DigitallySignedStruct, SignatureScheme,
    };
    use std::sync::Arc;

    /// Accepts the test's self-signed certificate.
    #[derive(Debug)]
    struct AcceptAny(Vec<SignatureScheme>);

    type Verified<T> = Result<T, rustls::Error>;

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Verified<ServerCertVerified> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Verified<HandshakeSignatureValid> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Verified<HandshakeSignatureValid> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.clone()
        }
    }

    let (cert, key) = generate_test_cert("localhost").unwrap();
    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        )
        .unwrap();
    let client_config = rustls::ClientConfig::builder();
    let schemes = client_config
        .crypto_provider()
        .signature_verification_algorithms
        .supported_schemes();
    let client_config = client_config
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(schemes)))
        .with_no_client_auth();

    timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let (peer, accepted) = tokio::join!(
            async {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                let name = ServerName::try_from("localhost").unwrap();
                connector.connect(name, tcp).await.unwrap()
            },
            async {
                let (tcp, _) = listener.accept().await.unwrap();
                acceptor.accept(tcp).await.unwrap()
            }
        );
        let mut peer = peer;
        let tls = crate::sip::Transport::Tls;
        let remote = accepted.get_ref().0.peer_addr().unwrap();
        let server = TlsConnection::from_server_stream(
            accepted,
            SipAddr::new(tls, addr.into()),
            SipAddr::new(tls, remote.into()),
            None,
        )
        .await
        .unwrap();
        let (sender, mut incoming) = unbounded_channel();
        tokio::spawn(async move { server.serve_loop(sender, Duration::ZERO).await });
        let invalid = packet(false, "Expires: soon\r\nContent-Length: 2\r\n", b"ab");
        let response = malformed_stream(&mut peer, &mut incoming, &invalid)
            .await
            .expect("no response");
        assert_bad_request(&response);
    })
    .await
    .unwrap();
}

#[cfg(feature = "websocket")]
mod websocket {
    use super::*;
    use crate::transport::{stream::StreamConnection, websocket::WebSocketConnection, SipAddr};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{handshake::server, Message};
    use tokio_tungstenite::WebSocketStream;

    type Peer = WebSocketStream<tokio::net::TcpStream>;
    type Incoming = tokio::sync::mpsc::UnboundedReceiver<TransportEvent>;

    /// The peer of a served [`WebSocketConnection`], and the peer's port.
    async fn ws_pair() -> (Peer, u16, Incoming) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = SipAddr::new(crate::sip::Transport::Ws, addr.into());
        let (connection, peer) = tokio::join!(WebSocketConnection::connect(&remote, None), async {
            let (stream, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_hdr_async(
                stream,
                |_: &server::Request, mut response: server::Response| {
                    let sip = "sip".parse().unwrap();
                    response.headers_mut().insert("sec-websocket-protocol", sip);
                    Ok(response)
                },
            )
            .await
            .unwrap()
        });
        let connection = connection.unwrap();
        let (sender, incoming) = unbounded_channel();
        tokio::spawn(async move { connection.serve_loop(sender, Duration::ZERO).await });
        (peer, addr.port(), incoming)
    }

    fn message(binary: bool, bytes: &[u8]) -> Message {
        if binary {
            Message::Binary(bytes.to_vec().into())
        } else {
            Message::Text(String::from_utf8(bytes.to_vec()).unwrap().into())
        }
    }

    /// [`malformed_stream`] with one WebSocket message for each SIP message.
    async fn malformed_ws(
        peer: &mut Peer,
        incoming: &mut Incoming,
        binary: bool,
        invalid: &[u8],
    ) -> Option<Response> {
        let barrier = wire(
            "INVITE sip:b@example.com SIP/2.0",
            "192.0.2.1:5060",
            "",
            b"barrier",
        );
        peer.send(message(binary, invalid)).await.unwrap();
        peer.send(message(binary, &barrier)).await.unwrap();
        peer.send(message(true, b"\r\n\r\n")).await.unwrap();
        let Some(TransportEvent::Incoming(valid, _, _)) = incoming.recv().await else {
            panic!("no incoming message")
        };
        // RFC 3261 §18.2.1, for text and binary messages.
        let via = valid.via_header().unwrap().value().to_string();
        assert!(via.contains("received=127.0.0.1"), "{via}");
        assert_eq!(
            body(valid),
            b"barrier",
            "malformed message reached application"
        );
        let mut response = None;
        loop {
            match peer.next().await.unwrap().unwrap() {
                Message::Binary(pong) if pong == b"\r\n".as_slice() => return response,
                Message::Text(text) if response.is_none() => {
                    response = Some(Response::try_from(text.as_str()).unwrap());
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn websocket_invalid_header_value_gets_400_and_the_connection_goes_on() {
        timeout(Duration::from_secs(5), async {
            let (mut peer, port, mut incoming) = ws_pair().await;
            for binary in [false, true] {
                for header in [
                    "Expires: soon\r\n",
                    "Max-Forwards: many\r\n",
                    "Contact: <>\r\n",
                    // A WebSocket message ends by itself, so this costs only
                    // the message too.
                    "Content-Length: 3\r\n",
                ] {
                    let invalid = wire(
                        "INVITE sip:b@example.com SIP/2.0",
                        "192.0.2.1:5060;rport",
                        header,
                        b"ab",
                    );
                    let first = malformed_ws(&mut peer, &mut incoming, binary, &invalid)
                        .await
                        .expect("no response");
                    assert_bad_request(&first);
                    let via = first.via_header().unwrap().value().to_string();
                    assert!(via.contains("received=127.0.0.1"), "{via}");
                    assert!(via.contains(&format!("rport={port}")), "{via}");
                    // RFC 3261 §8.2.7: the same To tag for the same request.
                    let second = malformed_ws(&mut peer, &mut incoming, binary, &invalid)
                        .await
                        .expect("no response");
                    assert_eq!(
                        first.to_header().unwrap().value(),
                        second.to_header().unwrap().value()
                    );
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn websocket_malformed_message_without_response_is_dropped() {
        timeout(Duration::from_secs(5), async {
            let (mut peer, _, mut incoming) = ws_pair().await;
            let mut dropped: Vec<Vec<u8>> = [
                "SIP/2.0 200 OK",
                "ACK sip:b@example.com SIP/2.0",
                "CANCEL sip:b@example.com SIP/2.0",
            ]
            .iter()
            .map(|start| wire(start, "127.0.0.1:5060", "Expires: soon\r\n", b"ab"))
            .collect();
            // Without a Via, and no SIP at all.
            dropped.push(b"OPTIONS sip:b@example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n".to_vec());
            dropped.push(b"hello".to_vec());
            for binary in [false, true] {
                for bytes in &dropped {
                    let response = malformed_ws(&mut peer, &mut incoming, binary, bytes).await;
                    let text = String::from_utf8_lossy(bytes);
                    assert!(response.is_none(), "answered: {text}");
                }
            }
        })
        .await
        .unwrap();
    }
}
