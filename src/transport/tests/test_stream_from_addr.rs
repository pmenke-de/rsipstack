//! The local address of outgoing TCP and TLS connections.

use crate::{
    platform::CancellationToken,
    sip::transport::Transport,
    transport::{SipAddr, TransportLayer},
};
use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};

/// An address of the documentation range (RFC 5737), which no host has.
const NOT_HERE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn transports() -> Vec<Transport> {
    vec![
        Transport::Tcp,
        #[cfg(feature = "rustls")]
        Transport::Tls,
    ]
}

/// Where a connection to 127.0.0.1 over `transport` comes from, or the error
/// of a layer that cannot open it. Nobody answers the TLS handshake.
async fn source_seen(layer: &TransportLayer, transport: Transport) -> crate::Result<IpAddr> {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = SipAddr::new(transport, peer.local_addr().unwrap().into());
    let accepted = async {
        let mut lookup = std::pin::pin!(layer.lookup(&target, None));
        let mut accept = std::pin::pin!(peer.accept());
        tokio::select! {
            biased;
            accepted = &mut accept => Ok(accepted.unwrap().1.ip()),
            opened = &mut lookup => match opened {
                Ok(_) => Ok(accept.await.unwrap().1.ip()),
                Err(e) => Err(e),
            },
        }
    };
    timeout(Duration::from_secs(2), accepted).await.unwrap()
}

#[tokio::test]
async fn a_connection_comes_from_the_address_that_is_set() {
    for transport in transports() {
        let layer = TransportLayer::new(CancellationToken::new());
        // Linux has all of 127.0.0.0/8.
        let source = match cfg!(target_os = "linux") {
            true => Ipv4Addr::new(127, 0, 0, 2),
            false => Ipv4Addr::LOCALHOST,
        };
        layer.set_source_addrs(Some(source), None);
        let seen = source_seen(&layer, transport).await.unwrap();
        assert_eq!(seen, source, "{transport}");

        layer.set_source_addrs(Some(NOT_HERE), None);
        match source_seen(&layer, transport).await {
            Err(crate::Error::IoError(e)) => {
                assert_eq!(e.kind(), ErrorKind::AddrNotAvailable, "{transport}")
            }
            other => panic!("{transport}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn the_other_family_is_left_to_the_system() {
    for transport in transports() {
        let layer = TransportLayer::new(CancellationToken::new());
        let not_here = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        layer.set_source_addrs(None, Some(not_here));
        let seen = source_seen(&layer, transport).await.unwrap();
        assert_eq!(seen, Ipv4Addr::LOCALHOST, "{transport}");
    }
}
