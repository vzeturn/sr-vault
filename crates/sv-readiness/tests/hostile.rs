#![cfg(feature = "checks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod net;
use net::*;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use sv_readiness::checks::{Cloud, Request, RunReport};
use sv_readiness::facts::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

const HOST: &str = "srv.example.test";
const PORTS: [u16; 6] = [636, 389, 6514, 22, 3128, 443];

/// Every kind of check over TCP, against the same server.
async fn all_against(real: SocketAddr, ca: Option<&Ca>) -> (Arc<Net>, RunReport) {
    let net = Net::new();
    net.name(HOST, &["10.9.0.6"]);
    net.name(Cloud::Global.host(), &["10.9.0.6"]);
    PORTS
        .iter()
        .for_each(|p| net.lead(&format!("10.9.0.6:{p}"), real));
    let r = net.run(vec![
        directory(HOST, ca),
        log_target(HOST, ca),
        Request::Backup {
            host: HOST.into(),
            port: 22,
            host_key: Some("SHA256:made-up".into()),
            login: None,
            path: "x".into(),
        },
        microsoft(None, ca),
        microsoft(Some(HOST), ca),
    ]);
    let r = r.await;
    (net, r)
}
fn microsoft(proxy: Option<&str>, ca: Option<&Ca>) -> Request {
    let (cloud, tenant) = (Cloud::Global, "example.test".to_owned());
    let extra_ca_pem = ca.map(|c| c.pem.clone());
    match proxy {
        None => Request::MicrosoftDirect {
            cloud,
            tenant,
            extra_ca_pem,
        },
        Some(host) => Request::MicrosoftProxy {
            host: host.into(),
            port: 3128,
            cloud,
            tenant,
            extra_ca_pem,
        },
    }
}
const FIRST: [Check; 6] = [
    Check::Ldaps,
    Check::StartTls,
    Check::LogConnection,
    Check::BackupTarget,
    Check::MsVaultDirect,
    Check::MsVaultProxy,
];

#[tokio::test]
async fn h1_a_silent_server() {
    let real = serve(|mut s| async move {
        let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
    });
    let start = Instant::now();
    let (_, r) = all_against(real.await, None).await;
    for c in FIRST {
        assert_eq!(fault(&r, c), Fault::TimedOut, "{c:?}");
    }
    assert!(
        start.elapsed() < Duration::from_secs(25),
        "{:?}",
        start.elapsed()
    );
}

/// The beginning of what each protocol expects, one byte per second.
#[tokio::test]
async fn h2_a_server_that_drips() {
    let real = serve(|mut s| async move {
        let mut first = [0u8; 1];
        // Wait until it is clear what is spoken; SSH servers speak first.
        let _ = tokio::time::timeout(Duration::from_millis(300), s.peek(&mut first)).await;
        let text: &[u8] = match first[0] {
            0x16 => b"\x16\x03\x03\x20\x00\x02\x00\x1f\xfc\x03\x03aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            0x30 => b"\x30\x84\x00\x00\x10\x00\x02\x01\x01aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            b'C' => b"HTTP/1.1 200 OK\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            _ => b"SSH-2.0-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        };
        for b in text {
            if s.write_all(&[*b]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let start = Instant::now();
    let (_, r) = all_against(real.await, None).await;
    for c in FIRST {
        assert_eq!(fault(&r, c), Fault::TimedOut, "{c:?}");
    }
    assert!(
        start.elapsed() < Duration::from_secs(25),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn h3_a_flood() {
    for fill in [b"a", b"\n", b"\x16", b"\x30", b"\x00"] {
        static SENT: AtomicUsize = AtomicUsize::new(0);
        SENT.store(0, Ordering::SeqCst);
        let real = serve(move |mut s| async move {
            let block = vec![fill[0]; 16 << 10];
            while let Ok(n) = s.write(&block).await {
                SENT.fetch_add(n, Ordering::SeqCst);
            }
        });
        let start = Instant::now();
        let (_, r) = all_against(real.await, None).await;
        for c in FIRST {
            let f = fault(&r, c);
            let good = matches!(
                f,
                Fault::TooLarge
                    | Fault::BadAnswer
                    | Fault::SshFailed
                    | Fault::TlsFailed
                    | Fault::ConnectionClosed
                    | Fault::TimedOut
            );
            assert!(good, "{c:?} {f:?}");
        }
        assert!(start.elapsed() < Duration::from_secs(15));
        // Six connections of at most half a MiB, and what the system holds in between.
        assert!(SENT.load(Ordering::SeqCst) < 60 << 20);
    }
}

#[tokio::test]
async fn h4_closed_or_noise() {
    let (_, r) = all_against(serve(|s| async move { drop(s) }).await, None).await;
    for c in FIRST {
        let f = fault(&r, c);
        assert!(
            matches!(f, Fault::ConnectionClosed | Fault::SshFailed),
            "{c:?} {f:?}"
        );
    }
    for noise in [
        &b"HTTP/1.0 400 Bad Request\r\n\r\n"[..],
        b"220 mail.example.test ready\r\n",
        b"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7",
        b"SSH-2.0-other\r\n\x00\x00\x00\x01\x01\x01\x01\x01",
        b"\x15\x03\x03\x00\x02\x02\x28",
    ] {
        let real = serve(move |mut s| async move {
            let _ = s.write_all(noise).await;
            let _ = tokio::time::timeout(Duration::from_millis(200), s.read(&mut [0; 4096])).await;
        });
        let (_, r) = all_against(real.await, None).await;
        for c in FIRST {
            let f = fault(&r, c);
            let good = matches!(
                f,
                Fault::ConnectionClosed
                    | Fault::BadAnswer
                    | Fault::SshFailed
                    | Fault::TlsFailed
                    | Fault::ProxyRefused
            );
            assert!(good, "{c:?} {f:?}");
        }
    }
}

/// A server that counts what it gets after the handshake.
async fn counting(tls: TlsAcceptor, got: Arc<AtomicUsize>) -> SocketAddr {
    serve(move |s| {
        let (tls, got) = (tls.clone(), got.clone());
        async move {
            if let Ok(mut s) = tls.accept(s).await {
                let n = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
                got.fetch_add(usize::try_from(n.unwrap_or(0)).unwrap(), Ordering::SeqCst);
            }
        }
    })
    .await
}

#[tokio::test]
async fn h5_wrong_certificates() {
    let (ca, other) = (Ca::new("made up CA"), Ca::new("other CA"));
    let right = |p: &mut rcgen::CertificateParams| p.subject_alt_names = vec![dns(HOST)];
    let cases = [
        (other.leaf(right), Some(&ca), Fault::TlsNotTrusted),
        (ca.leaf(right), None, Fault::TlsNotTrusted),
        (
            ca.leaf(|p| p.subject_alt_names = vec![dns("other.example.test")]),
            Some(&ca),
            Fault::TlsWrongName,
        ),
        (
            ca.leaf(|p| {
                right(p);
                p.not_after = rcgen::date_time_ymd(2021, 1, 1);
            }),
            Some(&ca),
            Fault::TlsExpired,
        ),
        (
            ca.leaf(|p| {
                right(p);
                p.not_before = rcgen::date_time_ymd(2098, 1, 1);
            }),
            Some(&ca),
            Fault::TlsNotYetValid,
        ),
    ];
    for ((pem, tls), ca, expected) in cases {
        let got = Arc::new(AtomicUsize::new(0));
        let real = counting(tls, got.clone()).await;
        let net = Net::new();
        net.name(HOST, &["10.9.0.6"]);
        net.lead("10.9.0.6:636", real);
        net.lead("10.9.0.6:6514", real);
        let r = net
            .run(vec![directory(HOST, ca), log_target(HOST, ca)])
            .await;
        for c in [Check::Ldaps, Check::LogConnection] {
            assert_eq!(fault(&r, c), expected);
            let seen = find(&r, c).cert.as_ref().unwrap();
            assert_eq!(seen.fingerprint_sha256, fingerprint(&pem));
            assert_eq!(seen.fingerprint_sha256.len(), 95);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(got.load(Ordering::SeqCst), 0, "something was sent");
    }
}

fn fingerprint(pem: &str) -> String {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
    let hex: Vec<_> = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    hex.join(":")
}

#[tokio::test]
async fn h5_a_ca_that_is_none() {
    let net = Net::new();
    let junk = [
        "no certificate".to_owned(),
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned(),
        "x".repeat(300 << 10),
    ];
    for pem in junk {
        let ca = Request::LogTarget {
            host: "10.9.0.6".into(),
            port: 6514,
            ca_pem: Some(pem),
            sender: "v".into(),
        };
        let r = net.run(vec![ca]).await;
        assert_eq!(fault(&r, Check::LogConnection), Fault::CaInvalid);
    }
    assert!(net.wall.opened().is_empty());
}

/// Control and direction signs, and names without end.
#[tokio::test]
async fn h12_a_certificate_with_odd_text() {
    let ca = Ca::new("made up CA");
    let evil = format!("a\u{202e}b\u{7}<script>\n{}", "x".repeat(4000));
    let (_, tls) = ca.leaf(|p| {
        p.distinguished_name
            .push(rcgen::DnType::CommonName, evil.as_str());
        p.subject_alt_names = (0..200)
            .map(|n| dns(&format!("n{n}.example.test")))
            .collect();
    });
    let net = Net::new();
    net.name(HOST, &["10.9.0.6"]);
    net.lead("10.9.0.6:6514", counting(tls, Arc::default()).await);
    let r = net.run(vec![log_target(HOST, Some(&ca))]).await;
    assert_eq!(fault(&r, Check::LogConnection), Fault::TlsWrongName);
    let c = find(&r, Check::LogConnection).cert.as_ref().unwrap();
    assert!(c.subject.chars().count() < 200 && c.names.len() == 20);
    assert!(!c.subject.contains(['\u{202e}', '\u{7}', '\n']));
}

// LDAP

/// Answers after the handshake: what the client says is thrown away.
async fn after_tls<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, answer: &[u8]) {
    let mut buf = [0u8; 4096];
    if s.read(&mut buf).await.is_ok() {
        let _ = s.write_all(answer).await;
        let _ = tokio::time::timeout(Duration::from_secs(1), s.read(&mut buf)).await;
    }
}

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let n = u16::try_from(body.len()).unwrap().to_be_bytes();
    [&[tag, 0x82, n[0], n[1]][..], &body].concat()
}
fn entry(attribute: &str, value: &str) -> Vec<u8> {
    let values = tlv(0x31, &[&tlv(0x04, &[value.as_bytes()])]);
    let one = tlv(0x30, &[&tlv(0x04, &[attribute.as_bytes()]), &values]);
    let list = tlv(0x30, &[&one]);
    tlv(0x30, &[&[2, 1, 2], &tlv(0x64, &[&tlv(0x04, &[]), &list])])
}
fn done(code: u8) -> Vec<u8> {
    vec![0x30, 12, 2, 1, 2, 0x65, 7, 0x0a, 1, code, 4, 0, 4, 0]
}

async fn ldaps_that_answers(answer: Vec<u8>) -> RunReport {
    let ca = Ca::new("made up CA");
    let tls = ca.server(HOST);
    let real = serve(move |s| {
        let (tls, answer) = (tls.clone(), answer.clone());
        async move {
            if let Ok(s) = tls.accept(s).await {
                after_tls(s, &answer).await;
            }
        }
    });
    let net = Net::new();
    net.name(HOST, &["10.9.0.6"]);
    net.lead("10.9.0.6:636", real.await);
    net.run(vec![directory(HOST, Some(&ca))]).await
}

#[tokio::test]
async fn h6_ldap_answers() {
    let deep = [0x30u8, 0x82, 0x7f, 0xf0].repeat(8200);
    let nested = tlv(0x30, &[&[2, 1, 2], &[0xa0, 0x80].repeat(20_000)]);
    let bad: Vec<(Vec<u8>, Fault)> = vec![
        (
            b"\x30\x84\xff\xff\xff\xff\x02\x01\x02".to_vec(),
            Fault::TooLarge,
        ),
        (
            b"\x30\x83\x02\x00\x00\x02\x01\x02".to_vec(),
            Fault::TooLarge,
        ),
        (b"\x30\x80\x02\x01\x02".to_vec(), Fault::BadAnswer),
        (
            b"\x30\x88\xff\xff\xff\xff\xff\xff\xff\xff".to_vec(),
            Fault::BadAnswer,
        ),
        (b"\x30\x00".to_vec(), Fault::BadAnswer),
        (b"\x30\x03\x02\x01\x02".to_vec(), Fault::BadAnswer),
        (b"\x30\x05\x02\x01\x02\x65\x7f".to_vec(), Fault::BadAnswer),
        (
            b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
            Fault::BadAnswer,
        ),
        (deep, Fault::BadAnswer),
        (nested, Fault::BadAnswer),
        // No entry, no right to read, a flood of small entries.
        (done(0), Fault::BadAnswer),
        (done(50), Fault::BadAnswer),
        (entry("x", "y").repeat(40), Fault::TooLarge),
    ];
    for (n, (answer, expected)) in bad.into_iter().enumerate() {
        let r = ldaps_that_answers(answer).await;
        assert_eq!(fault(&r, Check::Ldaps), expected, "case {n}");
        assert_eq!(
            find(&r, Check::DirectoryClock).seen,
            Seen::NotTested(Why::StepBefore)
        );
    }
    let r = ldaps_that_answers([entry("currentTime", "20010101000000.0Z"), done(0)].concat()).await;
    assert_eq!(fact(&r, Check::Ldaps), &Fact::Ldaps);
    assert!(
        matches!(fact(&r, Check::DirectoryClock), Fact::DirectoryClock { offset_ms } if *offset_ms < -700_000_000_000)
    );
    for odd in ["", "tomorrow", "99999999999999.0Z"] {
        let r = ldaps_that_answers([entry("currentTime", odd), done(0)].concat()).await;
        assert_eq!(fact(&r, Check::Ldaps), &Fact::Ldaps);
        assert_eq!(
            find(&r, Check::DirectoryClock).seen,
            Seen::NotTested(Why::NotSupported)
        );
    }
}

#[tokio::test]
async fn h6_start_tls() {
    const YES: &[u8] = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00";
    let no = [&YES[..9], &[2], &YES[10..]].concat();
    // A stranger on the way puts plain LDAP behind the answer, to be read as if it came encrypted.
    let injected = [YES, &entry("currentTime", "20260101000000.0Z"), &done(0)].concat();
    let ca = Ca::new("made up CA");
    for (answer, good, expected) in [
        (no, true, Fault::StartTlsRefused),
        (done(0), true, Fault::BadAnswer),
        (injected, false, Fault::BadAnswer),
    ] {
        let tls = ca.server(HOST);
        let real = serve(move |mut s: TcpStream| {
            let (tls, answer) = (tls.clone(), answer.clone());
            async move {
                let _ = s.read(&mut [0; 100]).await;
                let _ = s.write_all(&answer).await;
                if let Ok(s) = tls.accept(s).await {
                    after_tls(s, b"").await;
                }
            }
        });
        let net = Net::new();
        net.name(HOST, &["10.9.0.6"]);
        net.lead("10.9.0.6:389", real.await);
        let r = net.run(vec![directory(HOST, Some(&ca))]).await;
        let f = fault(&r, Check::StartTls);
        assert!(
            f == expected || !good && matches!(f, Fault::TlsFailed),
            "{f:?}"
        );
        assert!(
            !r.observations
                .iter()
                .any(|o| matches!(o.seen, Seen::Fact(Fact::DirectoryClock { .. })))
        );
    }
}

/// The DNS of the domain names too many, forbidden and odd servers.
#[tokio::test]
async fn directory_from_the_dns() {
    use sv_readiness::checks::wire::ServiceHost;
    let net = Net::new();
    let host = |n: u16| ServiceHost {
        name: format!("dc{n:02}.example.test"),
        port: 389,
        priority: 40 - n,
    };
    let all = (0..30).chain(0..30).map(host).collect();
    net.services
        .lock()
        .unwrap()
        .insert("_ldap._tcp.dc._msdcs.example.test".into(), all);
    net.name("dc29.example.test", &["127.0.0.1"]);
    net.name("dc28.example.test", &["10.9.0.6"]);
    let ask = |domain: &str| Request::Directory {
        domain: Some(domain.into()),
        hosts: vec![],
        ca_pem: None,
    };
    let r = net.run(vec![ask("Example.Test")]).await;
    assert_eq!(
        fact(&r, Check::Controllers),
        &Fact::Controllers { count: 30 }
    );
    // What only the DNS server names was shown to nobody: counted, not contacted.
    assert!(net.wall.opened().is_empty());
    let shown = Request::Directory {
        domain: Some("example.test".into()),
        hosts: vec!["dc28.example.test".into()],
        ca_pem: None,
    };
    let r = net.run(vec![shown]).await;
    let tested = |c: Check| r.observations.iter().filter(|o| o.check == c).count();
    assert_eq!((tested(Check::Ldaps), tested(Check::StartTls)), (1, 1));
    assert_eq!(net.wall.opened(), [at("10.9.0.6:389"), at("10.9.0.6:636")]);
    for (domain, expected) in [
        ("other.test", Fault::NameNotFound),
        ("a b", Fault::AddressInvalid),
        ("10.9.0.6", Fault::AddressInvalid),
    ] {
        let r = net.run(vec![ask(domain)]).await;
        assert_eq!(fault(&r, Check::Controllers), expected);
    }
}

// Time

fn ntp_answer(ask: &[u8], leap: u8, stratum: u8, ahead: i64, reference: &[u8; 4]) -> Vec<u8> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let seconds = i64::try_from(now.as_secs()).unwrap() + 2_208_988_800 + ahead;
    let fraction = (u64::from(now.subsec_nanos()) << 32) / 1_000_000_000;
    let mut time = u32::try_from(seconds & 0xffff_ffff)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    time.extend(u32::try_from(fraction).unwrap().to_be_bytes());
    let mut out = vec![
        leap << 6 | 4 << 3 | 4,
        stratum,
        6,
        0xec,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        1,
    ];
    out.extend(reference);
    out.extend(&time);
    out.extend(&ask[40..48]);
    out.extend(&time);
    out.extend(&time);
    out
}

async fn ntp(answer: impl Fn(&[u8]) -> Vec<u8> + Send + 'static, from_other: bool) -> Seen {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let net = Net::new();
    net.lead("10.9.0.6:123", s.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 100];
        while let Ok((n, from)) = s.recv_from(&mut buf).await {
            let socket = if from_other { &other } else { &s };
            let _ = socket.send_to(&answer(&buf[..n]), from).await;
        }
    });
    let r = net.run(vec![time_servers(&["10.9.0.6"])]).await;
    server.abort();
    find(&r, Check::TimeServer).seen.clone()
}

#[tokio::test]
async fn h7_time_servers() {
    let offset = |s: &Seen| match s {
        Seen::Fact(Fact::TimeServer {
            offset_ms,
            stratum: 2,
        }) => *offset_ms,
        other => panic!("{other:?}"),
    };
    let right = |ahead: i64| move |ask: &[u8]| ntp_answer(ask, 0, 2, ahead, b"\x0a\x09\x00\x01");
    assert!(offset(&ntp(right(0), false).await).abs() < 500);
    assert!((offset(&ntp(right(3600), false).await) - 3_600_000).abs() < 500);
    assert!((offset(&ntp(right(-3600), false).await) + 3_600_000).abs() < 500);
    // Forged from another address: never used.
    assert_eq!(ntp(right(3600), true).await, Seen::Fault(Fault::TimedOut));
    let forged = |ask: &[u8]| {
        let mut a = ntp_answer(ask, 0, 2, 3600, b"\x0a\x09\x00\x01");
        a[24..32].copy_from_slice(b"notmine!");
        a
    };
    assert_eq!(ntp(forged, false).await, Seen::Fault(Fault::BadAnswer));
    let lost = |ask: &[u8]| ntp_answer(ask, 3, 0, 0, b"INIT");
    assert!(matches!(
        ntp(lost, false).await,
        Seen::Fault(Fault::NotSynchronised | Fault::Refused)
    ));
    let kiss = |ask: &[u8]| ntp_answer(ask, 0, 0, 0, b"RATE");
    assert_eq!(ntp(kiss, false).await, Seen::Fault(Fault::Refused));
    let unsure = |ask: &[u8]| ntp_answer(ask, 3, 2, 0, b"\x0a\x09\x00\x01");
    assert_eq!(
        ntp(unsure, false).await,
        Seen::Fault(Fault::NotSynchronised)
    );
    assert_eq!(
        ntp(|_| b"short".to_vec(), false).await,
        Seen::Fault(Fault::BadAnswer)
    );
    assert_eq!(
        ntp(|_| vec![0; 48], false).await,
        Seen::Fault(Fault::BadAnswer)
    );
}

// Syslog

#[tokio::test]
async fn h8_syslog_closes_after_the_message() {
    let ca = Ca::new("made up CA");
    for closes in [true, false] {
        let tls = ca.server(HOST);
        let real = serve(move |s| {
            let tls = tls.clone();
            async move {
                let Ok(mut s) = tls.accept(s).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                assert!(
                    text.contains(" vault.example.test sr-vault - readiness - "),
                    "{text}"
                );
                if closes {
                    drop(s);
                } else {
                    let _ = s.read(&mut buf).await;
                }
            }
        });
        let net = Net::new();
        net.name(HOST, &["10.9.0.6"]);
        net.lead("10.9.0.6:6514", real.await);
        let r = net.run(vec![log_target(HOST, Some(&ca))]).await;
        assert_eq!(fact(&r, Check::LogConnection), &Fact::LogConnection);
        if closes {
            assert_eq!(fault(&r, Check::LogMessage), Fault::ConnectionClosed);
        } else {
            assert!(
                matches!(fact(&r, Check::LogMessage), Fact::LogMessage { id } if id.starts_with("readiness-"))
            );
        }
    }
}

// Microsoft

const KEYS: &str = r#"{"keys":[{"kid":"a"},{"kid":"b"}]}"#;

fn http(status: &str, headers: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// `proxy`: what the proxy answers to CONNECT; then the made-up Microsoft follows.
async fn ask_microsoft(
    ca: &Ca,
    proxy: Option<&'static [u8]>,
    answer: Vec<u8>,
    flood: bool,
) -> (RunReport, String) {
    let tls = ca.server(Cloud::Global.host());
    let heard = Arc::new(std::sync::Mutex::new(String::new()));
    let ears = heard.clone();
    let real = serve(move |mut s: TcpStream| {
        let (tls, answer, ears) = (tls.clone(), answer.clone(), ears.clone());
        async move {
            let mut buf = vec![0u8; 8192];
            if let Some(proxy) = proxy {
                let n = s.read(&mut buf).await.unwrap_or(0);
                ears.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
                let _ = s.write_all(proxy).await;
            }
            let Ok(mut s) = tls.accept(s).await else {
                return;
            };
            let n = s.read(&mut buf).await.unwrap_or(0);
            ears.lock()
                .unwrap()
                .push_str(&String::from_utf8_lossy(&buf[..n]));
            let _ = s.write_all(&answer).await;
            while flood && s.write_all(&[b' '; 8192]).await.is_ok() {}
            let _ = s.shutdown().await;
        }
    });
    let real = real.await;
    let net = Net::new();
    net.name(Cloud::Global.host(), &["10.9.0.6"]);
    net.name(HOST, &["10.9.0.6"]);
    net.lead("10.9.0.6:443", real);
    net.lead("10.9.0.6:3128", real);
    let r = net
        .run(vec![microsoft(proxy.map(|_| HOST), Some(ca))])
        .await;
    let heard = heard.lock().unwrap().clone();
    (r, heard)
}

#[tokio::test]
async fn h9_microsoft_directly() {
    let ca = Ca::new("made up inspection");
    let date = "Date: Mon, 01 Jan 2001 00:00:00 GMT\r\n";
    let (r, heard) = ask_microsoft(&ca, None, http("200 OK", date, KEYS), false).await;
    assert_eq!(
        fact(&r, Check::MsVaultDirect),
        &Fact::MsVaultDirect { keys: 2 }
    );
    assert!(
        matches!(fact(&r, Check::MsClock), Fact::MsClock { offset_ms } if *offset_ms < -700_000_000_000)
    );
    assert!(
        heard.starts_with("GET /example.test/discovery/v2.0/keys HTTP/1.1\r\n"),
        "{heard}"
    );
    assert!(
        !heard.to_lowercase().contains("authorization") && !heard.to_lowercase().contains("cookie")
    );

    let (r, _) = ask_microsoft(&ca, None, http("200 OK", "", r#"{"keys":[]}"#), false).await;
    assert_eq!(
        fact(&r, Check::MsVaultDirect),
        &Fact::MsVaultDirect { keys: 0 }
    );
    assert_eq!(
        find(&r, Check::MsClock).seen,
        Seen::NotTested(Why::NotSupported)
    );
    let away = "Location: https://169.254.169.254/\r\n";
    for (answer, flood, expected) in [
        (
            http("200 OK", "", "<html>Please sign in</html>"),
            false,
            Fault::BadAnswer,
        ),
        (
            http("400 Bad Request", "", "{}"),
            false,
            Fault::TenantUnknown,
        ),
        (http("404 Not Found", "", "{}"), false, Fault::TenantUnknown),
        (http("302 Found", away, ""), false, Fault::BadAnswer),
        (
            http("503 Service Unavailable", "", ""),
            false,
            Fault::BadAnswer,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n".to_vec(),
            true,
            Fault::TooLarge,
        ),
        (b"HTTP/1.1 200 OK\r\nX: ".to_vec(), true, Fault::BadAnswer),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{".to_vec(),
            false,
            Fault::ConnectionClosed,
        ),
        (b"".to_vec(), false, Fault::ConnectionClosed),
        (b"SMTP\r\n\r\n".to_vec(), false, Fault::BadAnswer),
    ] {
        let name = String::from_utf8_lossy(&answer).into_owned();
        let (r, _) = ask_microsoft(&ca, None, answer, flood).await;
        assert_eq!(fault(&r, Check::MsVaultDirect), expected, "{name}");
        assert_eq!(
            find(&r, Check::MsClock).seen,
            Seen::NotTested(Why::StepBefore)
        );
        // Only the one address that was shown.
        assert_eq!(r.total, 1);
    }
}

#[tokio::test]
async fn h9_microsoft_through_a_proxy() {
    let ca = Ca::new("made up inspection");
    let keys = || http("200 OK", "", KEYS);
    let (r, heard) = ask_microsoft(
        &ca,
        Some(b"HTTP/1.1 200 Connection established\r\nX: y\r\n\r\n"),
        keys(),
        false,
    )
    .await;
    assert_eq!(
        fact(&r, Check::MsVaultProxy),
        &Fact::MsVaultProxy { keys: 2 }
    );
    assert!(heard.starts_with("CONNECT login.microsoftonline.com:443 HTTP/1.1\r\nHost: login.microsoftonline.com:443\r\n\r\n"), "{heard}");
    for (proxy, expected) in [
        (
            &b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"[..],
            Fault::ProxyWantsSignIn,
        ),
        (b"HTTP/1.1 403 Forbidden\r\n\r\n", Fault::ProxyRefused),
        (b"HTTP/1.1 999 What\r\n\r\n", Fault::BadAnswer),
        (b"HTTP/1.1\r\n\r\n", Fault::BadAnswer),
        (b"ICY 200 OK\r\n\r\n", Fault::BadAnswer),
    ] {
        let (r, heard) = ask_microsoft(&ca, Some(proxy), keys(), false).await;
        assert_eq!(fault(&r, Check::MsVaultProxy), expected);
        assert!(!heard.to_lowercase().contains("authorization"));
    }
    let bad = Request::MicrosoftDirect {
        cloud: Cloud::Global,
        tenant: "a/../b".into(),
        extra_ca_pem: None,
    };
    let net = Net::new();
    net.name(Cloud::Global.host(), &["10.9.0.6"]);
    assert_eq!(
        fault(&net.run(vec![bad]).await, Check::MsVaultDirect),
        Fault::TenantUnknown
    );
    assert!(net.wall.opened().is_empty());
}
