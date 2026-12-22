//! The stateless 400 of the transports to a request the parser rejects.

use crate::sip::prelude::{HeadersExt, ToTypedHeader};
use crate::sip::{Header, Method, Param, Response, SipMessage, StatusCode, Transport};
use crate::transport::SipConnection;
use crate::Result;
use alloc::string::String;
use alloc::{format, vec};
use core::net::SocketAddr;
use sha2::{Digest, Sha256};

/// The 400 to `packet`, a message from `source` that must not reach the
/// application. `None` or an error when it must not or cannot be answered: a
/// response, an ACK or CANCEL, or a request whose Via, From, To, Call-ID or
/// CSeq is not usable.
///
/// `tag_seed` is the secret of the listener or connection for the To tag.
pub(super) fn bad_request_response(
    packet: &[u8],
    source: SocketAddr,
    transport: Transport,
    tag_seed: &str,
) -> Result<Option<Response>> {
    // Unvalidated: a request whose Expires, Contact or Max-Forwards is
    // broken still gets its 400, as long as the headers the response
    // is built from parse (checked below).
    let (message, body_start) = crate::sip::parser::parse_message_head_unvalidated(packet)?;
    let SipMessage::Request(mut request) = message else {
        return Ok(None);
    };
    // Stateless handling must ignore ACK and CANCEL (RFC 3261 §8.2.7).
    if matches!(request.method, Method::Ack | Method::Cancel) {
        return Ok(None);
    }
    request.from_header()?.typed()?;
    request.to_header()?.typed()?;
    request.call_id_header()?;
    if request.cseq_header()?.method()? != request.method {
        return Ok(None);
    }
    request.cseq_header()?.seq()?;
    let via = request.top_via_header()?.typed()?;
    // Over UDP, a stateless error cannot use a reliable Via connection or
    // multicast routing. Drop these errors instead of guessing a route. On a
    // stream the response takes the request's connection, whatever the Via says.
    if transport == Transport::Udp
        && (via.transport != Transport::Udp
            || via.params.iter().any(|p| matches!(p, Param::Maddr(_))))
    {
        return Ok(None);
    }
    let wants_rport = via.params.iter().any(|p| matches!(p, Param::Rport(_)));
    SipConnection::build_via_received(request.via_header_mut()?, source, transport)?;
    if !wants_rport {
        request.via_header_mut()?.update_first_value(|h| {
            let mut via = h.typed()?;
            via.params.retain(|p| !matches!(p, Param::Rport(_)));
            Ok(via.into())
        })?;
    }
    if request.to_header()?.tag()?.is_none() {
        // RFC 3261 §8.2.7 requires a repeatable To tag for stateless
        // responses. A secret seed also makes the tag unpredictable.
        let mut digest = Sha256::new();
        digest.update(tag_seed.as_bytes());
        digest.update(&packet[..body_start]);
        let tag: String = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        request.to_header_mut()?.mut_tag(tag.into())?;
    }
    let mut headers = request.headers;
    headers.retain(|h| {
        matches!(
            h,
            Header::Via(_) | Header::From(_) | Header::To(_) | Header::CallId(_) | Header::CSeq(_)
        )
    });
    headers.push(Header::ContentLength(0u32.into()));
    Ok(Some(Response {
        status_code: StatusCode::BadRequest,
        wire_reason: None,
        version: request.version,
        headers,
        body: vec![],
    }))
}

/// Logs a message with intact framing that a stream or WebSocket transport
/// skips because of `error`, and returns the 400 to send on the same
/// connection, if any.
pub(super) fn reject_stream_message(
    packet: &[u8],
    error: &crate::sip::Error,
    source: SocketAddr,
    transport: Transport,
    tag_seed: &str,
) -> Option<Response> {
    let response = bad_request_response(packet, source, transport, tag_seed)
        .ok()
        .flatten();
    tracing::warn!(
        src = %source,
        %transport,
        %error,
        answered = response.is_some(),
        "rejected a SIP message with an invalid header"
    );
    response
}
