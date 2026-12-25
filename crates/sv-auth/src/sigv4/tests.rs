#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use crate::clock::ManualClock;
use crate::machine::MachineInput;
use crate::store::MemoryStore;
use sv_types::MachineCredentials;

/// 2027-01-15T08:00:00Z
const T0: i64 = 1_800_000_000_000;
const STAMP: &str = "20270115T080000Z";
const HOST: &str = "vault.example.test";
const TARGET: &str = "secretsmanager.GetSecretValue";
const BODY: &[u8] = br#"{"SecretId":"erp/db"}"#;
const SIGNED: &str = "content-type;host;x-amz-date;x-amz-target";

struct Setup {
    v4: SigV4,
    machines: Machines,
    clock: Arc<ManualClock>,
    id: String,
    keys: MachineCredentials,
}

fn setup() -> Setup {
    let clock = Arc::new(ManualClock::new(T0));
    let machines = Machines::new(Arc::new(MemoryStore::default()), clock.clone());
    let input = MachineInput {
        name: "erp".into(),
        allowed_cidrs: vec!["10.1.0.0/16".into()],
        cert_fingerprints: vec![],
        token_ttl_secs: 900,
    };
    let (machine, keys) = machines.create(&input).unwrap();
    let v4 = SigV4::new(
        SigV4Config::default(),
        machines.clone(),
        Arc::new(MemoryStore::default()),
        clock.clone(),
    )
    .unwrap();
    Setup {
        v4,
        machines,
        clock,
        id: machine.id,
        keys,
    }
}

fn ip() -> IpAddr {
    "10.1.2.3".parse().unwrap()
}

/// A request in owned form, so tests can change one part after signing.
#[derive(Clone)]
struct Req {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Req {
    fn set(&mut self, name: &str, value: &str) {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        self.headers.push((name.into(), value.into()));
    }

    fn parts(&self) -> Vec<(&str, &[u8])> {
        self.headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_slice()))
            .collect()
    }

    fn send(&self, s: &Setup) -> Result<MachineIdentity, SigV4Error> {
        self.send_from(s, ip())
    }

    fn send_from(&self, s: &Setup, ip: IpAddr) -> Result<MachineIdentity, SigV4Error> {
        self.send_as(s, ip, ActionClass::Change)
    }

    fn send_as(
        &self,
        s: &Setup,
        ip: IpAddr,
        class: ActionClass,
    ) -> Result<MachineIdentity, SigV4Error> {
        let headers = self.parts();
        s.v4.authenticate(
            &AwsRequest {
                method: &self.method,
                path: &self.path,
                query: &self.query,
                headers: &headers,
                body: &self.body,
            },
            ip,
            class,
        )
    }
}

/// Signs a plain POST / with a canonical form written out by hand, not with the code under test.
fn sign(key_id: &str, secret: &str, stamp: &str, extra: &[(&str, &str)]) -> Req {
    sign_for(TARGET, key_id, secret, stamp, extra)
}

fn sign_for(target: &str, key_id: &str, secret: &str, stamp: &str, extra: &[(&str, &str)]) -> Req {
    use aws_lc_rs::{digest, hmac};
    let text = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let sha = |b: &[u8]| text(digest::digest(&digest::SHA256, b).as_ref());
    let mac = |k: &[u8], d: &str| {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), d.as_bytes())
            .as_ref()
            .to_vec()
    };
    let mut headers = vec![
        ("content-type", "application/x-amz-json-1.1"),
        ("host", HOST),
        ("x-amz-date", stamp),
        ("x-amz-target", target),
    ];
    headers.extend_from_slice(extra);
    headers.sort_unstable();
    let names = headers.iter().map(|h| h.0).collect::<Vec<_>>().join(";");
    let lines: String = headers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let canonical = format!("POST\n/\n\n{lines}\n{names}\n{}", sha(BODY));
    let day = &stamp[..8];
    let scope = format!("{day}/eu-west-1/secretsmanager/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        sha(canonical.as_bytes())
    );
    let mut key = format!("AWS4{secret}").into_bytes();
    for part in [day, "eu-west-1", "secretsmanager", "aws4_request"] {
        key = mac(&key, part);
    }
    let signature = text(&mac(&key, &to_sign));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={names}, Signature={signature}"
    );
    let mut all: Vec<_> = headers
        .iter()
        .map(|(n, v)| ((*n).to_owned(), v.as_bytes().to_vec()))
        .collect();
    all.push(("Authorization".into(), auth.into_bytes()));
    Req {
        method: "POST".into(),
        path: "/".into(),
        query: String::new(),
        headers: all,
        body: BODY.to_vec(),
    }
}

fn good(s: &Setup) -> Req {
    sign(&s.keys.access_key_id, &s.keys.secret_access_key, STAMP, &[])
}

fn why(r: Result<MachineIdentity, SigV4Error>) -> SigV4Refusal {
    match r {
        Err(SigV4Error::Refused(r)) => r,
        other => panic!(
            "expected a refusal, got {:?}",
            other.map(|m| m.principal.id)
        ),
    }
}

#[test]
fn a_signed_request_is_accepted_once() {
    let s = setup();
    let r = good(&s);
    let who = r.send(&s).unwrap();
    assert_eq!(who.principal.id, format!("machine:{}", s.id));
    assert_eq!(who.principal.method, sv_types::AuthMethod::SigV4);
    assert_eq!(why(r.send(&s)), SigV4Refusal::Replay);
    s.clock.advance(299_000);
    assert_eq!(why(r.send(&s)), SigV4Refusal::Replay);
}

#[test]
fn of_two_equal_requests_at_once_one_wins() {
    let s = setup();
    let r = good(&s);
    let ok = std::thread::scope(|t| {
        let runs: Vec<_> = (0..8).map(|_| t.spawn(|| r.send(&s).is_ok())).collect();
        runs.into_iter()
            .filter_map(|h| h.join().ok())
            .filter(|x| *x)
            .count()
    });
    assert_eq!(ok, 1);
}

/// R27.
#[test]
fn only_reads_may_come_twice() {
    let s = setup();
    let make = |target: &str| {
        let (id, secret) = (&s.keys.access_key_id, &s.keys.secret_access_key);
        sign_for(target, id, secret, STAMP, &[])
    };
    for action in [
        "GetSecretValue",
        "BatchGetSecretValue",
        "DescribeSecret",
        "ListSecrets",
        "ListSecretVersionIds",
    ] {
        let target = format!("secretsmanager.{action}");
        let class = ActionClass::of(&target);
        assert_eq!(class, ActionClass::Read, "{action}");
        let r = make(&target);
        assert!(r.send_as(&s, ip(), class).is_ok());
        assert!(r.send_as(&s, ip(), class).is_ok(), "{action}");
    }
    for target in [
        "secretsmanager.PutSecretValue",
        "secretsmanager.DeleteSecret",
        "secretsmanager.getsecretvalue",
        "secretsmanager.GetSecretValue2",
        "other.GetSecretValue",
        "GetSecretValue",
        "x",
    ] {
        assert_eq!(ActionClass::of(target), ActionClass::Change, "{target}");
        let r = make(target);
        // Also when the caller has the class wrong.
        assert!(r.send_as(&s, ip(), ActionClass::Read).is_ok());
        let again = r.send_as(&s, ip(), ActionClass::Read);
        assert_eq!(why(again), SigV4Refusal::Replay, "{target}");
    }
    // The window still ends.
    let r = make(TARGET);
    s.clock.advance(300_001);
    let late = r.send_as(&s, ip(), ActionClass::Read);
    assert_eq!(why(late), SigV4Refusal::Skew);
}

/// R16 with a real signature.
#[test]
fn a_temporary_key_ends_with_the_renewal_of_the_credentials() {
    let s = setup();
    let secret_id = Secret::from(s.keys.secret_id.as_str());
    let who = s.machines.check_secret(&s.keys.role_id, &secret_id, ip());
    let t = s.machines.issue_temporary(&who.unwrap()).unwrap();
    let token = t.session_token.expose();
    let (id, secret) = (&t.access_key_id, t.secret_access_key.expose());
    let r = sign(id, secret, STAMP, &[("x-amz-security-token", token)]);
    let who = r.send_as(&s, ip(), ActionClass::Read).unwrap();
    assert!(who.temporary);
    s.machines.renew_credentials(&s.id).unwrap();
    let after = r.send_as(&s, ip(), ActionClass::Read);
    assert_eq!(why(after), SigV4Refusal::Wrong);
}

#[test]
fn any_change_after_signing_is_refused() {
    let s = setup();
    let changes: Vec<fn(&mut Req)> = vec![
        |r| r.method = "PUT".into(),
        |r| r.path = "/other".into(),
        |r| r.query = "a=b".into(),
        |r| r.body = br#"{"SecretId":"other"}"#.to_vec(),
        |r| r.body.clear(),
        |r| r.set("host", "evil.example.test"),
        |r| r.set("x-amz-target", "secretsmanager.PutSecretValue"),
        |r| r.set("content-type", "text/plain"),
        |r| r.set("x-amz-date", "20270115T080001Z"),
        |r| r.set("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
    ];
    for (i, change) in changes.into_iter().enumerate() {
        let mut r = good(&s);
        change(&mut r);
        assert_eq!(why(r.send(&s)), SigV4Refusal::Wrong, "case {i}");
    }
    // The refused ones did not use the signature up.
    assert!(good(&s).send(&s).is_ok());
}

#[test]
fn time_window() {
    for (move_ms, ok) in [
        (300_000, true),
        (-300_000, true),
        (300_001, false),
        (-300_001, false),
    ] {
        let s = setup();
        let r = good(&s);
        s.clock.advance(move_ms);
        if ok {
            assert!(r.send(&s).is_ok(), "{move_ms}");
        } else {
            assert_eq!(why(r.send(&s)), SigV4Refusal::Skew);
        }
    }
}

#[test]
fn critical_headers_must_be_signed_and_single() {
    let s = setup();
    for name in ["host", "x-amz-date", "x-amz-target"] {
        let mut r = good(&s);
        let auth = String::from_utf8(r.headers.last().unwrap().1.clone()).unwrap();
        let fewer = SIGNED
            .replace(&format!(";{name}"), "")
            .replace(&format!("{name};"), "");
        r.set("Authorization", &auth.replace(SIGNED, &fewer));
        assert_eq!(why(r.send(&s)), SigV4Refusal::NotSigned, "{name}");
    }
    // An extra header of the AWS family that was not signed.
    let mut r = good(&s);
    r.headers.push(("X-Amz-Meta".into(), b"x".to_vec()));
    assert_eq!(why(r.send(&s)), SigV4Refusal::NotSigned);
    for name in ["Host", "X-Amz-Date", "X-Amz-Target", "Authorization"] {
        let mut r = good(&s);
        r.headers.push((name.into(), b"second".to_vec()));
        assert_eq!(why(r.send(&s)), SigV4Refusal::Incomplete, "{name}");
    }
}

#[test]
fn malformed_input_is_refused_without_panic() {
    let s = setup();
    let base = good(&s);
    let auth = String::from_utf8(base.headers.last().unwrap().1.clone()).unwrap();
    let mut r = base.clone();
    r.headers.pop();
    assert_eq!(why(r.send(&s)), SigV4Refusal::Missing);
    // Presigned form: not supported.
    r.query = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=00".into();
    assert_eq!(why(r.send(&s)), SigV4Refusal::Missing);
    let mut bad = vec![
        String::new(),
        "AWS4-HMAC-SHA256".into(),
        "Bearer x".into(),
        auth.replace("AWS4-HMAC-SHA256", "AWS4-HMAC-SHA1"),
        auth.replace("secretsmanager", "s3"),
        auth.replace("aws4_request", "aws5_request"),
        auth.replace("/20270115/", "/20270114/"),
        auth.replace("Signature=", "Signature=zz"),
        auth.replace("SignedHeaders=", "SignedHeaders=;;"),
        format!("{auth}, Signature=00"),
        "x".repeat(MAX_AUTH_HEADER + 1),
        auth.replace(", ", "\u{e9}"),
    ];
    // Every shortened form as well.
    bad.extend((0..auth.len()).map(|n| auth[..n].to_owned()));
    for b in bad {
        let mut r = base.clone();
        r.set("Authorization", &b);
        assert!(r.send(&s).is_err(), "{b}");
    }
    for date in [
        "",
        "20270115",
        "20270115T080000",
        "20271315T080000Z",
        "2027é115T08000Z",
    ] {
        let mut r = base.clone();
        r.set("x-amz-date", date);
        assert_eq!(why(r.send(&s)), SigV4Refusal::Incomplete, "{date}");
    }
    for query in ["%", "%2", "%zz", "a=%f"] {
        let mut r = base.clone();
        r.query = query.into();
        assert_eq!(why(r.send(&s)), SigV4Refusal::Incomplete);
    }
    let mut r = base.clone();
    r.set("content-type", "x");
    r.headers.last_mut().unwrap().1 = vec![0xff, 0xfe];
    assert_eq!(why(r.send(&s)), SigV4Refusal::Incomplete);
}

#[test]
fn unknown_key_and_wrong_secret_look_the_same() {
    let s = setup();
    let unknown = sign("AKIAUNKNOWN", &s.keys.secret_access_key, STAMP, &[]);
    let wrong = sign(&s.keys.access_key_id, "guess", STAMP, &[]);
    assert_eq!(why(unknown.send(&s)), SigV4Refusal::Wrong);
    assert_eq!(why(wrong.send(&s)), SigV4Refusal::Wrong);
}

#[test]
fn place_and_state_of_the_machine_count() {
    let s = setup();
    let outside = good(&s).send_from(&s, "10.2.0.1".parse().unwrap());
    assert!(matches!(
        outside,
        Err(SigV4Error::Auth(AuthError::Refused(
            Refusal::AddressNotAllowed
        )))
    ));
    assert!(s.machines.delete(&s.id).unwrap());
    assert_eq!(why(good(&s).send(&s)), SigV4Refusal::Wrong);
}

#[test]
fn temporary_keys_need_their_token() {
    let s = setup();
    let t = s
        .machines
        .issue_temporary(&{
            let secret_id = Secret::from(s.keys.secret_id.as_str());
            let who = s.machines.check_secret(&s.keys.role_id, &secret_id, ip());
            who.unwrap()
        })
        .unwrap();
    let token = t.session_token.expose();
    let secret = t.secret_access_key.expose();
    let with = |token: &str| {
        sign(
            &t.access_key_id,
            secret,
            STAMP,
            &[("x-amz-security-token", token)],
        )
    };
    let ok = with(token);
    assert!(ok.send(&s).is_ok());
    assert_eq!(why(with("other").send(&s)), SigV4Refusal::Wrong);
    // Without the token, and a token with a lasting key.
    let none = sign(&t.access_key_id, secret, STAMP, &[]);
    assert_eq!(why(none.send(&s)), SigV4Refusal::Wrong);
    let mut lasting = good(&s);
    lasting.set("x-amz-security-token", token);
    assert_eq!(why(lasting.send(&s)), SigV4Refusal::Wrong);
    // After its end the key does not exist.
    s.clock.set(t.expires_at);
    let late = stamp(t.expires_at);
    let r = sign(
        &t.access_key_id,
        secret,
        &late,
        &[("x-amz-security-token", token)],
    );
    assert_eq!(why(r.send(&s)), SigV4Refusal::Wrong);
}

/// Milliseconds as the AWS basic form.
fn stamp(ms: i64) -> String {
    let t = samael::Timestamp::from_millisecond(ms).unwrap().to_string();
    let digits: String = t[..19].chars().filter(|c| !"-:".contains(*c)).collect();
    format!("{digits}Z")
}

/// All cases of the published suite, header form: the folder "v4" of
/// tests/aws-signing-test-suite in the repository awslabs/aws-c-auth.
#[test]
#[ignore = "needs a checkout of the published AWS suite: set AWS_SIGV4_SUITE to its v4 folder"]
fn published_aws_suite() {
    let root = std::env::var("AWS_SIGV4_SUITE").expect("AWS_SIGV4_SUITE");
    let mut done = 0;
    for dir in std::fs::read_dir(root).unwrap() {
        let dir = dir.unwrap().path();
        let read = |f: &str| {
            let t = std::fs::read_to_string(dir.join(f)).unwrap();
            t.replace("\r\n", "\n")
        };
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let ctx: serde_json::Value = serde_json::from_str(&read("context.json")).unwrap();
        let config = SigV4Config {
            service: ctx["service"].as_str().unwrap().into(),
            regions: vec![ctx["region"].as_str().unwrap().into()],
            normalize_path: ctx["normalize"].as_bool().unwrap(),
            ..SigV4Config::default()
        };
        let raw = read("header-signed-request.txt");
        let (head, body) = raw.split_once("\n\n").unwrap_or((&raw, ""));
        let (first, rest) = head.split_once('\n').unwrap();
        let (method, target) = first.split_once(' ').unwrap();
        let target = target.strip_suffix(" HTTP/1.1").unwrap();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        // Folded lines belong to the header before them.
        let joined = rest.replace("\n ", " ");
        let headers: Vec<_> = joined
            .lines()
            .map(|l| l.split_once(':').unwrap())
            .map(|(n, v)| (n, v.as_bytes()))
            .collect();
        let req = AwsRequest {
            method,
            path,
            query,
            headers: &headers,
            body: body.as_bytes(),
        };
        let p = parse(&config, &req).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            p.string_to_sign,
            read("header-string-to-sign.txt").trim_end(),
            "{name}"
        );
        let secret = Secret::from(ctx["credentials"]["secret_access_key"].as_str().unwrap());
        let computed = signature(&p, &config.service, &secret);
        assert_eq!(computed, p.signature, "{name}");
        assert_eq!(computed, read("header-signature.txt").trim(), "{name}");
        done += 1;
    }
    assert_eq!(done, 38);
}
