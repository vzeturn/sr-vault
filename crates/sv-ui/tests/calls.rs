//! The pages and the server fit together: every call has a route, every refusal and every action has words.
#![cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use sv_ui::calls::{CALLS, Call};
use sv_ui::parts::{ALL, Part, released};

type Out<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// "/secrets/{id}/reveal" and "/secrets/{}/reveal" become the same.
fn plain(path: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in path.chars() {
        match c {
            '{' => {
                inside = true;
                out.push_str("{}");
            }
            '}' => inside = false,
            _ if inside => {}
            c => out.push(c),
        }
    }
    out
}

/// "GET /secrets/{}" of every route that the server has.
fn routes() -> Vec<String> {
    let below = |r: &sv_server::routes::Route| {
        let path = r.path.strip_prefix("/api/v1").map(plain)?;
        Some(format!("{} {path}", r.method))
    };
    sv_server::routes::all().filter_map(below).collect()
}

fn in_release(part: Option<Part>) -> bool {
    part.is_none_or(released)
}

fn without_route(calls: &[Call], routes: &[String]) -> Vec<String> {
    calls
        .iter()
        .filter(|c| in_release(c.part))
        .map(|c| format!("{} {}", c.verb.name(), c.path))
        .filter(|c| !routes.contains(c))
        .collect()
}

#[test]
fn every_call_has_a_route() {
    let routes = routes();
    assert!(routes.len() > 40, "the table of the server was not read");
    let missing = without_route(CALLS, &routes);
    assert!(
        missing.is_empty(),
        "the server has no route for {missing:#?}"
    );
}

#[test]
fn a_call_without_a_route_is_found() {
    let made_up = Call {
        verb: sv_ui::api::Verb::Post,
        path: "/not-there",
        part: None,
    };
    assert_eq!(without_route(&[made_up], &routes()), ["POST /not-there"]);
}

/// A part that is off although the server can do it would be a hidden gap. The four of the first release are off on purpose.
#[test]
fn a_part_that_the_server_has_is_on() {
    let routes = routes();
    let on_purpose = [
        Part::Rotation,
        Part::Services,
        Part::Samples,
        Part::Readiness,
    ];
    for part in ALL
        .into_iter()
        .filter(|p| !released(*p) && !on_purpose.contains(p))
    {
        let calls: Vec<&Call> = CALLS.iter().filter(|c| c.part == Some(part)).collect();
        assert!(!calls.is_empty(), "{part:?} has no call");
        let there = calls
            .iter()
            .all(|c| routes.contains(&format!("{} {}", c.verb.name(), c.path)));
        assert!(
            !there,
            "the server has every route of {part:?}: switch it on"
        );
    }
}

fn files(folder: &Path, out: &mut Vec<PathBuf>) -> Out {
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The texts between quotation marks, without comments and tests.
fn literals(source: &str) -> Vec<String> {
    let code = source.split("#[cfg(test)]").next().unwrap_or_default();
    let mut out = vec![];
    for line in code.lines().filter(|l| !l.trim_start().starts_with("//")) {
        let mut parts = line.split('"');
        parts.next();
        while let Some(text) = parts.next() {
            out.push(text.to_owned());
            parts.next();
        }
    }
    out
}

/// The part of a text that is a path of the API: without the query, and without a "{}" that adds one.
fn path_of(text: &str) -> Option<String> {
    let path = plain(text.split(['?', '\\', ' ']).next()?);
    let glued = path.strip_suffix("{}").filter(|p| !p.ends_with('/'));
    let path = glued.map(str::to_owned).unwrap_or(path);
    let letters = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "/{}-.".contains(c);
    let has_name = path.contains(|c: char| c.is_ascii_lowercase());
    (has_name && path.contains('/') && path.chars().all(letters)).then_some(path)
}

/// Texts with a "/" that are no call.
const OTHER: &[&str] = &[
    "/signin",
    "/signin/",
    "/signin/microsoft",
    "/favicon.svg",
    "/brand/{}",
    "/oauth2/v2.0/token",
    "/api/v1",
    // An address that the sign-in refuses to go to.
    "/api",
    // "saml" or "microsoft": both starts are in the list.
    "{}/auth/{}/start",
    "/settings/",
];

#[test]
fn every_path_in_the_pages_is_in_the_list() -> Out {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = vec![];
    files(&src, &mut all)?;
    let skip = ["mock", "bin", "calls.rs", "samples.rs"];
    let mut seen = 0;
    let mut unknown = vec![];
    for file in all {
        let name = file.strip_prefix(&src)?.to_string_lossy().into_owned();
        if skip.iter().any(|s| name.starts_with(s)) {
            continue;
        }
        for text in literals(&std::fs::read_to_string(&file)?) {
            let Some(path) = path_of(&text) else { continue };
            let path = path
                .strip_prefix("/api/v1/")
                .map_or(path.clone(), |p| format!("/{p}"));
            // "{}/versions" is put behind another path.
            let known = if path.starts_with('/') {
                OTHER.contains(&path.as_str()) || CALLS.iter().any(|c| c.path == path)
            } else if path.starts_with("{}/") {
                let end = &path[2..];
                OTHER.contains(&path.as_str()) || CALLS.iter().any(|c| c.path.ends_with(end))
            } else {
                continue;
            };
            seen += 1;
            if !known {
                unknown.push(format!("{name}: {text}"));
            }
        }
    }
    assert!(
        seen > 60,
        "only {seen} paths were found, the reading is broken"
    );
    assert!(unknown.is_empty(), "not in calls.rs: {unknown:#?}");
    Ok(())
}

/// Reads the sources of the server, because a new action or refusal there has to get its words here.
#[test]
fn every_action_and_refusal_of_the_server_has_words() -> Out {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut all = vec![];
    for name in ["sv-server", "sv-core", "sv-auth"] {
        files(&crates.join(name).join("src"), &mut all)?;
    }
    let heads: Vec<&str> = sv_ui::actions::GROUPS.iter().map(|(g, ..)| *g).collect();
    let mut seen = 0;
    let mut silent = vec![];
    for file in all.iter().filter(|f| !f.to_string_lossy().contains("test")) {
        for text in literals(&std::fs::read_to_string(file)?) {
            let Some((head, rest)) = text.split_once('.') else {
                continue;
            };
            let word =
                |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_lowercase() || c == '_');
            let files = [
                "rs", "redb", "lock", "json", "xml", "key", "pem", "toml", "db",
            ];
            if (heads.contains(&head) || rest == "refused")
                && word(head)
                && word(rest)
                && !files.contains(&rest)
            {
                seen += 1;
                if sv_ui::actions::words(&text).is_none() {
                    silent.push(format!("{}: {text}", file.display()));
                }
            }
        }
    }
    assert!(
        seen > 60,
        "only {seen} actions were found, the reading is broken"
    );
    // These two mean a mistake in the pages themselves or in the server: the general sentence is right for them.
    let general = ["wrong_method", "wrong_type", "internal"];
    let errors = std::fs::read_to_string(crates.join("sv-server/src/error.rs"))?;
    let table = errors.split("fails! {").nth(1).ok_or("no table")?;
    let table = table.split("\n}").next().ok_or("no end")?;
    let codes: Vec<&str> = table.lines().filter_map(|l| l.split('"').nth(1)).collect();
    assert!(codes.len() > 20, "the table of refusals was not read");
    for code in codes.iter().filter(|c| !general.contains(c)) {
        if !sv_ui::is_known(code) {
            silent.push((*code).to_owned());
        }
    }
    assert!(silent.is_empty(), "no words for {silent:#?}");
    Ok(())
}
