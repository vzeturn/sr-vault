//! The files of a build with the headers that the server of the vault has to send (README.md of this crate).
use crate::cdp::{Out, text};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; \
    font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; connect-src 'self'";
const FONT: &str = "fonts/jetbrains-mono-latin-wght-normal.woff2";

pub struct Server {
    pub base: String,
    /// Addresses below /api that a page asked for: with the mock these are only the ways to the identity provider.
    asked: Arc<Mutex<Vec<String>>>,
}

impl Server {
    /// Microsoft: whether /signin/microsoft may connect to Microsoft, as the real server allows it.
    pub fn start(dir: PathBuf, microsoft: bool) -> Out<Self> {
        let door = TcpListener::bind("127.0.0.1:0").map_err(text("server"))?;
        let base = format!("http://{}", door.local_addr().map_err(text("server"))?);
        let asked = Arc::new(Mutex::new(vec![]));
        let log = asked.clone();
        std::thread::spawn(move || {
            for guest in door.incoming().flatten() {
                let (dir, log) = (dir.clone(), log.clone());
                std::thread::spawn(move || answer(guest, &dir, microsoft, &log));
            }
        });
        Ok(Self { base, asked })
    }

    pub fn take_asked(&self) -> Vec<String> {
        self.asked
            .lock()
            .map(|mut l| std::mem::take(&mut *l))
            .unwrap_or_default()
    }
}

/// A browser that hangs up early is no error of the test.
fn answer(guest: TcpStream, dir: &Path, microsoft: bool, log: &Mutex<Vec<String>>) -> Option<()> {
    let mut read = BufReader::new(guest.try_clone().ok()?);
    let mut first = String::new();
    read.read_line(&mut first).ok()?;
    let mut line = String::new();
    while read.read_line(&mut line).ok()? > 2 {
        line.clear();
    }
    let address = first.split(' ').nth(1)?;
    let path = address.split('?').next()?;
    let (status, kind, body) = if path.starts_with("/api/") {
        if let Ok(mut l) = log.lock() {
            l.push(address.to_owned());
        }
        if path.ends_with("/start") {
            // The page stays where it is, so what it shows on the way can be measured.
            ("204 No Content", "text/plain", vec![])
        } else {
            ("502 Bad Gateway", "text/html", b"<html>bad</html>".to_vec())
        }
    } else if let Some(name) = path.strip_prefix("/brand/") {
        if name.starts_with("fonts/") {
            let font = std::fs::read(dir.join(FONT)).ok()?;
            ("200 OK", "font/woff2", font)
        } else {
            ("200 OK", "image/svg+xml", logo(name).into_bytes())
        }
    } else {
        let name = match path.rsplit('/').next() {
            Some(n) if n.contains('.') && !path.contains("..") => path.trim_start_matches('/'),
            _ => "index.html",
        };
        match std::fs::read(dir.join(name)) {
            Ok(body) => ("200 OK", kind(name), body),
            Err(_) => ("404 Not Found", "text/plain", vec![]),
        }
    };
    let out = if microsoft && path == "/signin/microsoft" {
        " https://login.microsoftonline.com"
    } else {
        ""
    };
    let mut guest = guest;
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Content-Security-Policy: {CSP}{out}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\r\n",
        body.len()
    );
    guest.write_all(head.as_bytes()).ok()?;
    guest.write_all(&body).ok()
}

fn kind(name: &str) -> &'static str {
    match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript",
        Some("wasm") => "application/wasm",
        Some("css") => "text/css",
        Some("svg") => "image/svg+xml",
        Some("woff2") => "font/woff2",
        _ => "text/plain",
    }
}

/// A made-up logo that carries a script.
fn logo(name: &str) -> String {
    let ink = if name == "logo-light.svg" {
        "#152b39"
    } else {
        "#ffffff"
    };
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 220 40\"><script>document.title=\"hacked\";alert(1)</script>\
         <rect width=\"40\" height=\"40\" fill=\"{ink}\"/><text x=\"52\" y=\"29\" font-family=\"sans-serif\" font-size=\"26\" \
         font-weight=\"700\" fill=\"{ink}\">Sample Co</text></svg>"
    )
}
