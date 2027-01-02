//! The two questions a readiness check asks a directory: "switch to encryption" and "who are you and
//! what time is it". Both are fixed messages without a name or password.
//!
//! The client library of the sign-in (ldap3) is not used here: it looks names up itself, sets no limit
//! to the size of an answer and panics on some broken ones. A check talks to servers that nobody has
//! confirmed yet, so the answer is read with limits and parsed by `ldap-parser`.
use crate::checks::wire::io_fault;
use crate::facts::Fault;
use ldap_parser::FromBer;
use ldap_parser::ldap::{LdapMessage, ProtocolOp, ResultCode};
use std::io;
use time::PrimitiveDateTime;
use time::macros::format_description;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_MESSAGE: usize = 64 << 10;
const MAX_MESSAGES: usize = 16;

/// StartTLS (RFC 4511, 4.14.1), message 1.
const START_TLS: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";

/// One tag with a length below 128.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, u8::try_from(value.len()).unwrap_or(0)];
    out.extend_from_slice(value);
    out
}

/// Search of the root entry: base "", scope base, filter (objectClass=*), three attributes.
fn root_search() -> Vec<u8> {
    let attributes = [
        tlv(0x04, b"currentTime"),
        tlv(0x04, b"defaultNamingContext"),
        tlv(0x04, b"supportedLDAPVersion"),
    ];
    let search = [
        tlv(0x04, b""),
        vec![0x0a, 1, 0, 0x0a, 1, 0, 0x02, 1, 1, 0x02, 1, 5, 0x01, 1, 0],
        tlv(0x87, b"objectClass"),
        tlv(0x30, &attributes.concat()),
    ];
    tlv(
        0x30,
        &[vec![0x02, 1, 2], tlv(0x63, &search.concat())].concat(),
    )
}

/// Reads exactly one message, never more: what follows a StartTLS answer must not be read as LDAP.
async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, Fault> {
    let lost = |e: io::Error| io_fault(&e);
    let mut message = vec![0u8; 2];
    stream.read_exact(&mut message).await.map_err(lost)?;
    if message[0] != 0x30 {
        return Err(Fault::BadAnswer);
    }
    let length = match message[1] {
        short @ 0..=0x7f => usize::from(short),
        long @ 0x81..=0x84 => {
            let mut size = vec![0u8; usize::from(long & 0x7f)];
            stream.read_exact(&mut size).await.map_err(lost)?;
            message.extend_from_slice(&size);
            size.iter().fold(0, |n, b| n << 8 | usize::from(*b))
        }
        _ => return Err(Fault::BadAnswer),
    };
    if length > MAX_MESSAGE {
        return Err(Fault::TooLarge);
    }
    let head = message.len();
    message.resize(head + length, 0);
    stream
        .read_exact(&mut message[head..])
        .await
        .map_err(lost)?;
    Ok(message)
}

fn parse(bytes: &[u8]) -> Result<LdapMessage<'_>, Fault> {
    match LdapMessage::from_ber(bytes) {
        Ok(([], message)) => Ok(message),
        _ => Err(Fault::BadAnswer),
    }
}

pub(crate) async fn start_tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), Fault> {
    let lost = |e: io::Error| io_fault(&e);
    stream.write_all(START_TLS).await.map_err(lost)?;
    stream.flush().await.map_err(lost)?;
    let answer = read(stream).await?;
    match parse(&answer)?.protocol_op {
        ProtocolOp::ExtendedResponse(r) if r.result.result_code == ResultCode::Success => Ok(()),
        ProtocolOp::ExtendedResponse(_) => Err(Fault::StartTlsRefused),
        _ => Err(Fault::BadAnswer),
    }
}

/// Unix time in ms of the directory, if it says one. An error if this is no directory.
pub(crate) async fn root_entry<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<Option<i64>, Fault> {
    let lost = |e: io::Error| io_fault(&e);
    stream.write_all(&root_search()).await.map_err(lost)?;
    stream.flush().await.map_err(lost)?;
    let mut clock = None;
    let mut known = false;
    for _ in 0..MAX_MESSAGES {
        let answer = read(stream).await?;
        match parse(&answer)?.protocol_op {
            ProtocolOp::SearchResultEntry(entry) => {
                for a in entry.attributes {
                    let value = a.attr_vals.first().map(|v| v.0.as_ref());
                    if a.attr_type.0.eq_ignore_ascii_case("currentTime") {
                        clock = value.and_then(parse_time);
                    }
                    known = true;
                }
            }
            ProtocolOp::SearchResultDone(r) => {
                return if r.result_code == ResultCode::Success && known {
                    Ok(clock)
                } else {
                    Err(Fault::BadAnswer)
                };
            }
            ProtocolOp::SearchResultReference(_) | ProtocolOp::IntermediateResponse(_) => {}
            _ => return Err(Fault::BadAnswer),
        }
    }
    Err(Fault::TooLarge)
}

/// "20260102030405.0Z"
fn parse_time(value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    let whole = text.split('.').next()?;
    let format = format_description!("[year][month][day][hour][minute][second]");
    let at = PrimitiveDateTime::parse(whole, format).ok()?;
    at.assume_utc().unix_timestamp().checked_mul(1000)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_fixed_messages_are_well_formed() {
        for (bytes, id) in [(START_TLS.to_vec(), 1), (root_search(), 2)] {
            let message = parse(&bytes).unwrap();
            assert_eq!(message.message_id.0, id);
            match message.protocol_op {
                ProtocolOp::ExtendedRequest(r) => {
                    assert_eq!(r.request_name.0, "1.3.6.1.4.1.1466.20037");
                }
                ProtocolOp::SearchRequest(r) => {
                    assert_eq!(r.base_object.0, "");
                    assert_eq!(r.attributes.len(), 3);
                }
                other => unreachable!("{other:?}"),
            }
        }
    }

    #[test]
    fn times() {
        assert_eq!(parse_time(b"19700101000001.0Z"), Some(1000));
        assert_eq!(parse_time(b"20260102030405Z"), Some(1_767_323_045_000));
        for bad in [
            &b""[..],
            b"Z",
            b"20261301000000.0Z",
            b"99999999999999999Z",
            b"\xff",
        ] {
            assert_eq!(parse_time(bad), None);
        }
    }
}
