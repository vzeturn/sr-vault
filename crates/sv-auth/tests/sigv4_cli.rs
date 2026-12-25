//! Case V9: requests signed by the real AWS CLI, in a container, against a listener in this test.
//!
//! `cargo test -p sv-auth --test sigv4_cli -- --ignored`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::Arc;
use sv_auth::SystemClock;
use sv_auth::machine::{MachineIdentity, MachineInput, Machines};
use sv_auth::sigv4::{ActionClass, AwsRequest, SigV4, SigV4Config, SigV4Error, SigV4Refusal};
use sv_auth::store::MemoryStore;

const IMAGE: &str = "amazon/aws-cli:latest";

struct Received {
    first_line: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

fn read(stream: &TcpStream) -> Received {
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let first_line = line.trim_end().to_owned();
    let mut headers = Vec::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap();
        }
        headers.push((name.to_owned(), value.trim().as_bytes().to_vec()));
    }
    let mut body = vec![0; length];
    r.read_exact(&mut body).unwrap();
    Received {
        first_line,
        headers,
        body,
    }
}

fn verify(v4: &SigV4, r: &Received) -> Result<MachineIdentity, SigV4Error> {
    let mut words = r.first_line.split(' ');
    let (method, target) = (words.next().unwrap(), words.next().unwrap());
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let headers: Vec<_> = r
        .headers
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_slice()))
        .collect();
    let request = AwsRequest {
        method,
        path,
        query,
        headers: &headers,
        body: &r.body,
    };
    // Change: also a read counts once here, so the replay check sees the real request.
    let ip = "127.0.0.1".parse().unwrap();
    v4.authenticate(&request, ip, ActionClass::Change)
}

/// Runs one CLI command and gives back what it printed and what the server decided.
fn call(
    v4: &SigV4,
    listener: &TcpListener,
    keys: [(&str, &str); 3],
) -> (String, Received, Result<MachineIdentity, SigV4Error>) {
    let port = listener.local_addr().unwrap().port();
    let mut command = Command::new("docker");
    command.args(["run", "--rm", "-m", "256m", "--name"]);
    command.arg(format!("sv-test-awscli-{}", uuid::Uuid::new_v4().simple()));
    command.arg("--add-host=host.docker.internal:host-gateway");
    // Only the names are arguments; the values go through the environment.
    for (name, value) in keys {
        command.args(["-e", name]).env(name, value);
    }
    command.args([
        "-e",
        "AWS_EC2_METADATA_DISABLED=true",
        "-e",
        "AWS_MAX_ATTEMPTS=1",
        IMAGE,
    ]);
    command.args([
        "secretsmanager",
        "get-secret-value",
        "--secret-id",
        "erp/db ä",
    ]);
    command.args([
        "--region",
        "eu-west-1",
        "--output",
        "json",
        "--endpoint-url",
    ]);
    command.arg(format!("http://host.docker.internal:{port}"));
    std::thread::scope(|t| {
        let server = t.spawn(|| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read(&stream);
            let result = verify(v4, &request);
            let (status, body) = match &result {
                Ok(_) => (
                    "200 OK",
                    r#"{"Name":"erp/db","SecretString":"made-up"}"#.to_owned(),
                ),
                Err(e) => (
                    "400 Bad Request",
                    format!(r#"{{"__type":"{}"}}"#, e.aws_code()),
                ),
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/x-amz-json-1.1\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            (request, result)
        });
        let out = command.output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        let text = String::from_utf8_lossy(&text).into_owned();
        if !server.is_finished() && !text.contains("SecretString") {
            // Lets the listener go, so a failed start of the container does not hang the test.
            drop(TcpStream::connect(("127.0.0.1", port)));
        }
        let (request, result) = server
            .join()
            .unwrap_or_else(|_| panic!("no request: {text}"));
        (text, request, result)
    })
}

#[test]
#[ignore = "needs Docker and the image amazon/aws-cli"]
fn real_aws_cli() {
    let clock = Arc::new(SystemClock);
    let machines = Machines::new(Arc::new(MemoryStore::default()), clock.clone());
    let input = MachineInput {
        name: "erp".into(),
        allowed_cidrs: vec!["127.0.0.0/8".into()],
        cert_fingerprints: vec![],
        token_ttl_secs: 900,
    };
    let (machine, keys) = machines.create(&input).unwrap();
    let id = format!("machine:{}", machine.id);
    let replay = Arc::new(MemoryStore::default());
    let v4 = SigV4::new(SigV4Config::default(), machines.clone(), replay, clock).unwrap();
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();

    let lasting = [
        ("AWS_ACCESS_KEY_ID", keys.access_key_id.as_str()),
        ("AWS_SECRET_ACCESS_KEY", keys.secret_access_key.as_str()),
        ("AWS_SESSION_TOKEN", ""),
    ];
    let (text, request, result) = call(&v4, &listener, lasting);
    let who = result.unwrap();
    assert_eq!(who.principal.id, id);
    assert!(text.contains("made-up"), "{text}");
    // The same bytes again.
    let again = verify(&v4, &request);
    assert!(matches!(
        again,
        Err(SigV4Error::Refused(SigV4Refusal::Replay))
    ));
    // One changed byte in the body of the real request.
    let mut changed = request;
    changed.body[0] ^= 1;
    let r = verify(&v4, &changed);
    assert!(matches!(r, Err(SigV4Error::Refused(SigV4Refusal::Wrong))));

    let short = machines.issue_temporary(&who).unwrap();
    let temporary = [
        ("AWS_ACCESS_KEY_ID", short.access_key_id.as_str()),
        ("AWS_SECRET_ACCESS_KEY", short.secret_access_key.expose()),
        ("AWS_SESSION_TOKEN", short.session_token.expose()),
    ];
    let (_, _, result) = call(&v4, &listener, temporary);
    assert_eq!(result.unwrap().principal.id, id);

    let mut wrong = lasting;
    wrong[1].1 = "wrong";
    let (text, _, result) = call(&v4, &listener, wrong);
    assert!(matches!(
        result,
        Err(SigV4Error::Refused(SigV4Refusal::Wrong))
    ));
    assert!(text.contains("InvalidSignatureException"), "{text}");
}
