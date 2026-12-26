//! Runs after trunk, before the files are moved to dist/. Trunk writes an inline start script into index.html, which the CSP
//! forbids. This tool moves it to its own file and then checks every built file against the CSP.
use std::fmt::Write as _;
use std::path::Path;

/// The script text and the page with a script file in its place.
fn move_script(html: &str) -> Result<(String, Option<(String, String)>), String> {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    let mut found = None;
    while let Some(start) = rest.find("<script") {
        let open_end = rest[start..]
            .find('>')
            .ok_or("a script tag is not closed")?
            + start
            + 1;
        let close = rest[open_end..]
            .find("</script>")
            .ok_or("a script has no end")?
            + open_end;
        let (tag, body) = (&rest[start..open_end], rest[open_end..close].trim());
        out.push_str(&rest[..start]);
        rest = &rest[close + "</script>".len()..];
        if body.is_empty() {
            out.push_str(tag);
            out.push_str("</script>");
        } else if found.is_some() {
            return Err("more than one inline script".into());
        } else {
            let name = format!("start-{:016x}.js", fnv(body.as_bytes()));
            let _ = write!(out, r#"<script type="module" src="/{name}"></script>"#);
            found = Some((name, format!("{body}\n")));
        }
    }
    out.push_str(rest);
    Ok((out, found))
}

/// Only makes the file name change with its content.
fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// What the CSP of the server would block, or what would leave the local network.
fn findings(name: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut say = |what: &str| out.push(format!("{name}: {what}"));
    let lower = text.to_ascii_lowercase();
    if name.ends_with(".html") {
        if let Ok((_, Some(_))) = move_script(text) {
            say("inline script");
        }
        for tag in lower
            .split('<')
            .skip(1)
            .filter_map(|t| t.split_once('>'))
            .map(|(t, _)| t)
        {
            if tag.starts_with("style") {
                say("style element");
            }
            for attribute in tag.split_ascii_whitespace().skip(1) {
                if attribute.starts_with("style=") {
                    say("style attribute");
                }
                if attribute.starts_with("on") && attribute.contains('=') {
                    say("event attribute");
                }
                if ["src=", "href=", "action="]
                    .iter()
                    .any(|a| attribute.starts_with(a))
                    && (attribute.contains("//")
                        || attribute.contains("javascript:")
                        || attribute.contains("data:"))
                {
                    say("address outside the server");
                }
            }
        }
    }
    if name.ends_with(".css") {
        for part in lower.split("url(").skip(1) {
            let url = part.trim_start_matches(['"', '\'', ' ']);
            if url.starts_with("http") || url.starts_with("//") || url.starts_with("data:") {
                say("address outside the server");
            }
        }
        if lower.contains("@import") {
            say("import");
        }
    }
    if name.ends_with(".js")
        && (lower.contains("eval(")
            || lower.contains("new function(")
            || lower.contains("importscripts("))
    {
        say("code from text");
    }
    out
}

fn check(dir: &Path, found: &mut Vec<String>) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if path.is_dir() {
            check(&path, found)?;
        } else if [".html", ".css", ".js"].iter().any(|e| name.ends_with(e)) {
            found.extend(findings(
                &name,
                &std::fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))?,
            ));
        } else if ![".wasm", ".woff2", ".svg", ".txt"]
            .iter()
            .any(|e| name.ends_with(e))
        {
            found.push(format!("{name}: a file of this type is not expected"));
        }
    }
    Ok(())
}

fn run(dir: &Path) -> Result<(), String> {
    let index = dir.join("index.html");
    let (html, script) =
        move_script(&std::fs::read_to_string(&index).map_err(|e| format!("index.html: {e}"))?)?;
    if let Some((name, body)) = script {
        std::fs::write(dir.join(name), body).map_err(|e| e.to_string())?;
        std::fs::write(&index, html).map_err(|e| e.to_string())?;
    }
    let mut found = Vec::new();
    check(dir, &mut found)?;
    if found.is_empty() {
        Ok(())
    } else {
        Err(found.join("\n"))
    }
}

fn main() -> std::process::ExitCode {
    let Some(dir) = std::env::var_os("TRUNK_STAGING_DIR").or_else(|| std::env::args_os().nth(1))
    else {
        eprintln!("sv-ui-dist: give the folder with the built files");
        return std::process::ExitCode::FAILURE;
    };
    match run(Path::new(&dir)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("sv-ui-dist: {why}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_script_moves_to_a_file() {
        let html =
            "<head><script type=\"module\">\nimport init from '/a.js';\ninit();\n</script></head>";
        let (page, script) = move_script(html).unwrap_or_default();
        let (name, body) = script.unwrap_or_default();
        assert_eq!(body, "import init from '/a.js';\ninit();\n");
        assert_eq!(
            page,
            format!("<head><script type=\"module\" src=\"/{name}\"></script></head>")
        );
        assert!(findings("index.html", &page).is_empty());
        assert_eq!(
            move_script(&page),
            Ok((page.clone(), None)),
            "a second run changes nothing"
        );
    }

    #[test]
    fn odd_pages_stop_the_build() {
        assert!(move_script("<script>a</script><script>b</script>").is_err());
        assert!(move_script("<script>a").is_err());
        assert!(move_script("<script").is_err());
    }

    #[test]
    fn blocked_content_is_found() {
        for (name, text) in [
            ("a.html", "<script>x</script>"),
            ("a.html", "<style>a{}</style>"),
            ("a.html", "<p style=\"color:red\">"),
            ("a.html", "<p ONCLICK=\"x\">"),
            ("a.html", "<link href=\"https://fonts.example/a.css\">"),
            ("a.html", "<script src=\"//cdn.example/a.js\"></script>"),
            ("a.css", "@font-face{src:url(\"https://fonts.example/a\")}"),
            ("a.css", "a{background:url(data:image/png;base64,x)}"),
            ("a.css", "@import 'b.css';"),
            ("a.js", "eval('x')"),
            ("a.js", "new Function('x')"),
        ] {
            assert_eq!(findings(name, text).len(), 1, "{text}");
        }
        assert!(findings("a.css", "@font-face{src:url(\"/fonts/a.woff2\")}").is_empty());
    }
}
