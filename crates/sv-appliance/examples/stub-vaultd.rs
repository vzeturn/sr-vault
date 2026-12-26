//! Stand-in for sr-vaultd in the VM test: health and status over HTTPS with a certificate made at start. Never part of the ISO.
#![forbid(unsafe_code)]
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

fn answer(config: Arc<ServerConfig>, s: TcpStream) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut s = StreamOwned::new(ServerConnection::new(config).map_err(io::Error::other)?, s);
    let mut b = [0u8; 4096];
    let n = s.read(&mut b)?;
    let body = if b[..n].starts_with(b"GET /api/v1/status ") {
        r#"{"initialised":false,"sealed":true,"version":"stub","shares_needed":3,"shares_given":0,"auto_unseal":false,"time":0}"#
    } else {
        "{}"
    };
    write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    s.conn.send_close_notify();
    s.flush()
}

/// Uses the settings file like the real server, and shows a made-up setup code.
fn settings() -> io::Result<String> {
    let wrong = |what: &str| io::Error::other(format!("settings: {what}"));
    let path = std::env::args().skip_while(|a| a != "--config").nth(1);
    let text = std::fs::read_to_string(path.ok_or_else(|| wrong("--config"))?)?;
    let t: toml::Table = text.parse().map_err(io::Error::other)?;
    let get = |k: &str| t.get(k).and_then(|v| v.as_str()).ok_or_else(|| wrong(k));
    let code = std::path::Path::new(get("data_dir")?).join("setup-code");
    if !code.exists() {
        std::fs::write(code, "STUBS-STUBS-STUBS-STUBS")?;
    }
    Ok(get("listen")?.to_owned())
}

fn main() -> io::Result<()> {
    let listen = settings()?;
    let k =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).map_err(io::Error::other)?;
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(
        vec![k.cert.der().clone()],
        PrivatePkcs8KeyDer::from(k.signing_key.serialize_der()).into(),
    )
    .map_err(io::Error::other)?;
    let config = Arc::new(config);
    for s in TcpListener::bind(listen)?.incoming().flatten() {
        let config = config.clone();
        std::thread::spawn(move || answer(config, s));
    }
    Ok(())
}
