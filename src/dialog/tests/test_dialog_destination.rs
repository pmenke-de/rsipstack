//! A destination per dialog: the dialog's requests go to the address the
//! application set, and their Request-URI stays the remote target (the
//! peer's Contact). A route set takes precedence over the destination.
use crate::dialog::{
    dialog::Dialog, dialog_layer::DialogLayer, subscription::ServerSubscriptionDialog,
};
use crate::sip::Method;
use crate::transaction::endpoint::EndpointOption;
use crate::transaction::transaction::TransactionEvent;
use crate::transport::udp::UdpConnection;
use crate::transport::{SipAddr, TransportLayer};
use crate::EndpointBuilder;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tokio_util::sync::CancellationToken;

/// An endpoint on a UDP socket that accepts every SUBSCRIBE and hands the
/// server subscription dialog out. Returns its address and the dialogs.
async fn notifier(
    token: &CancellationToken,
) -> crate::Result<(SocketAddr, UnboundedReceiver<ServerSubscriptionDialog>)> {
    let transport_layer = TransportLayer::new(token.child_token());
    let udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(token.child_token()),
    )
    .await?;
    let addr: SocketAddr = udp.get_addr().get_socketaddr()?;
    transport_layer.add_transport(udp.into());
    let endpoint = EndpointBuilder::new()
        .with_user_agent("rsipstack-test")
        .with_transport_layer(transport_layer)
        .with_cancel_token(token.child_token())
        .with_option(EndpointOption {
            t1: Duration::from_millis(20),
            t1x64: Duration::from_millis(64 * 20),
            ..Default::default()
        })
        .build();
    let dialog_layer = Arc::new(DialogLayer::new(endpoint.inner.clone()));
    let mut incoming = endpoint.incoming_transactions()?;
    let endpoint_inner = endpoint.inner.clone();
    tokio::spawn(async move {
        let _ = endpoint_inner.serve().await;
    });

    let (dialog_sender, dialogs) = unbounded_channel();
    tokio::spawn(async move {
        while let Some(mut tx) = incoming.recv().await {
            if tx.original.method != Method::Subscribe {
                continue;
            }
            let (state_sender, _states) = unbounded_channel();
            let dialog = dialog_layer
                .get_or_create_server_subscription(&tx, state_sender, None, None)
                .expect("server subscription dialog");
            dialog.accept(None, None).expect("accept");
            while let Ok(event) = tx.tu_receiver.try_recv() {
                if let TransactionEvent::Respond(resp) = event {
                    tx.respond(resp).await.expect("respond");
                    break;
                }
            }
            dialog_sender.send(dialog).unwrap();
            tokio::spawn(async move { while tx.receive().await.is_some() {} });
        }
    });
    Ok((addr, dialogs))
}

/// Sends a SUBSCRIBE from `peer` with the given Contact and optional
/// Record-Route, and reads its 200.
async fn subscribe(
    peer: &UdpSocket,
    notifier: SocketAddr,
    contact: SocketAddr,
    record_route: Option<SocketAddr>,
) -> crate::Result<()> {
    let peer_addr = peer.local_addr()?;
    let record_route = record_route
        .map(|r| format!("Record-Route: <sip:{r};lr>\r\n"))
        .unwrap_or_default();
    let subscribe = format!(
        "SUBSCRIBE sip:1001@{notifier} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {peer_addr};branch=z9hG4bK-dest-sub\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:2001@example.com>;tag=watcher\r\n\
         To: <sip:1001@example.com>\r\n\
         Call-ID: dialog-destination-test\r\n\
         CSeq: 1 SUBSCRIBE\r\n\
         {record_route}\
         Contact: <sip:2001@{contact}>\r\n\
         Event: dialog\r\n\
         Expires: 60\r\n\
         Content-Length: 0\r\n\r\n",
    );
    peer.send_to(subscribe.as_bytes(), notifier).await?;
    let (text, _) = recv(peer).await.expect("the 200 to the SUBSCRIBE");
    assert!(text.starts_with("SIP/2.0 200"), "{text}");
    Ok(())
}

async fn recv(socket: &UdpSocket) -> Option<(String, SocketAddr)> {
    let mut buf = vec![0u8; 4096];
    let (len, src) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some((String::from_utf8_lossy(&buf[..len]).to_string(), src))
}

fn udp(addr: SocketAddr) -> SipAddr {
    SipAddr::new(crate::sip::transport::Transport::Udp, addr.into())
}

/// Answers a NOTIFY read as `text` from `src` with a 200.
async fn answer(socket: &UdpSocket, text: &str, src: SocketAddr) -> crate::Result<()> {
    let request = crate::sip::Request::try_from(text.as_bytes())?;
    let mut response = String::from("SIP/2.0 200 OK\r\n");
    for header in request.headers.iter() {
        if matches!(
            header,
            crate::sip::Header::Via(_)
                | crate::sip::Header::From(_)
                | crate::sip::Header::To(_)
                | crate::sip::Header::CallId(_)
                | crate::sip::Header::CSeq(_)
        ) {
            response.push_str(&format!("{header}\r\n"));
        }
    }
    response.push_str("Content-Length: 0\r\n\r\n");
    socket.send_to(response.as_bytes(), src).await?;
    Ok(())
}

/// A watcher behind NAT: its Contact names an address that does not reach
/// it. With the destination set to where the SUBSCRIBE came from, the
/// NOTIFY arrives there and keeps the Contact as Request-URI.
#[tokio::test]
async fn notify_goes_to_the_destination_with_the_contact_as_request_uri() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (notifier_addr, mut dialogs) = notifier(&token).await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let contact = UdpSocket::bind("127.0.0.1:0").await?;
    let contact_addr = contact.local_addr()?;

    subscribe(&peer, notifier_addr, contact_addr, None).await?;
    let dialog = tokio::time::timeout(Duration::from_secs(2), dialogs.recv())
        .await
        .expect("the server subscription dialog")
        .unwrap();
    let peer_addr = peer.local_addr()?;
    Dialog::ServerSubscription(dialog.clone()).set_destination(Some(udp(peer_addr)));
    assert_eq!(dialog.inner.destination(), Some(udp(peer_addr)));

    let sender = dialog.clone();
    let notify = tokio::spawn(async move { sender.notify(None, None).await });
    let (text, src) = recv(&peer).await.expect("the NOTIFY at the destination");
    assert!(
        text.starts_with(&format!("NOTIFY sip:2001@{contact_addr} SIP/2.0")),
        "the Request-URI must stay the Contact: {text}"
    );
    answer(&peer, &text, src).await?;
    let response = notify.await.unwrap()?.expect("a response to the NOTIFY");
    assert_eq!(response.status_code, crate::sip::StatusCode::OK);
    assert!(
        recv(&contact).await.is_none(),
        "nothing may go to the Contact's address"
    );
    token.cancel();
    Ok(())
}

/// A route set takes precedence: with a Record-Route in the SUBSCRIBE the
/// NOTIFY goes to the recorded proxy, not to the destination.
#[tokio::test]
async fn a_route_set_takes_precedence_over_the_destination() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (notifier_addr, mut dialogs) = notifier(&token).await?;
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let proxy = UdpSocket::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy.local_addr()?;
    let peer_addr = peer.local_addr()?;

    subscribe(&peer, notifier_addr, peer_addr, Some(proxy_addr)).await?;
    let dialog = tokio::time::timeout(Duration::from_secs(2), dialogs.recv())
        .await
        .expect("the server subscription dialog")
        .unwrap();
    Dialog::ServerSubscription(dialog.clone()).set_destination(Some(udp(peer_addr)));

    let sender = dialog.clone();
    let notify = tokio::spawn(async move { sender.notify(None, None).await });
    let (text, src) = recv(&proxy).await.expect("the NOTIFY at the proxy");
    assert!(text.starts_with("NOTIFY "), "{text}");
    answer(&proxy, &text, src).await?;
    notify.await.unwrap()?.expect("a response to the NOTIFY");
    token.cancel();
    Ok(())
}
