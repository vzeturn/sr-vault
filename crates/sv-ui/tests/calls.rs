//! A call that is missing in src/calls.rs never leaves the page: the button does nothing but say that it failed. So every
//! address in the sources is looked up in the list, and every entry of the list among the routes of the server.
#![allow(clippy::unwrap_used)]
use std::collections::BTreeSet;
use std::path::Path;

const CALLS: &str = include_str!("../src/calls.rs");
const PARTS: &str = include_str!("../src/parts.rs");
const RIGHTS: &str = include_str!("../../../docs/tests/rights.md");

/// "/machines/{id}" and "/machines/{}?x={y}" both become "/machines/{}".
fn plain(path: &str) -> String {
    let path = path.split('?').next().unwrap();
    let part = |p: &str| {
        if p.contains('{') {
            "{}".to_owned()
        } else {
            p.to_owned()
        }
    };
    path.split('/').map(part).collect::<Vec<_>>().join("/")
}

/// The texts between quotes that begin with a slash.
fn addresses(line: &str) -> impl Iterator<Item = &str> {
    line.split('"')
        .skip(1)
        .step_by(2)
        .filter(|s| s.len() > 1 && s.starts_with('/') && !s.contains(' '))
}

/// The parts that no release has yet: their calls wait for their routes.
fn waiting() -> BTreeSet<&'static str> {
    let off = |line: &'static str| line.trim().strip_suffix("=> false,");
    let names = PARTS.lines().filter_map(off).flat_map(|l| l.split('|'));
    names
        .filter_map(|n| n.trim().strip_prefix("Part::"))
        .collect()
}

/// Verb, address and part of each entry.
fn listed() -> Vec<(String, String, Option<&'static str>)> {
    let entry = |line: &'static str| {
        let line = line.trim();
        let rest = line
            .strip_prefix("call(")
            .or_else(|| line.strip_prefix("part("))?;
        let verb = rest.split(',').next()?.to_uppercase();
        let part = rest
            .split_once("Part::")
            .and_then(|(_, p)| p.split(')').next());
        Some((verb, plain(addresses(line).next()?), part))
    };
    CALLS.lines().filter_map(entry).collect()
}

fn routes() -> BTreeSet<(String, String)> {
    let row = |line: &str| {
        let action = line.strip_prefix('|')?.split('|').next()?;
        let action = action.replace('`', "");
        let (verb, path) = action.trim().split_once(' ')?;
        Some((verb.to_owned(), plain(path.strip_prefix("/api/v1")?)))
    };
    RIGHTS.lines().filter_map(row).collect()
}

fn read(folder: &Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if path.is_dir() {
            if name != "mock" {
                read(&path, out);
            }
        } else if name.ends_with(".rs") && name != "calls.rs" {
            let source = std::fs::read_to_string(&path).unwrap();
            for line in source.lines().filter(|l| !l.trim_start().starts_with("//")) {
                out.extend(addresses(line).map(|a| (name.to_owned(), plain(a))));
            }
        }
    }
}

#[test]
fn every_call_of_the_list_is_a_route_of_the_server() {
    let (listed, routes, waiting) = (listed(), routes(), waiting());
    assert!(listed.len() > 100, "the list was not read");
    let unknown: Vec<_> = listed
        .iter()
        .filter(|(verb, path, _)| !routes.contains(&(verb.clone(), path.clone())))
        .filter(|(_, _, part)| part.is_none_or(|p| !waiting.contains(p)))
        .collect();
    assert!(unknown.is_empty(), "no such route: {unknown:?}");
}

#[test]
fn every_address_in_the_pages_is_in_the_list() {
    let listed: BTreeSet<String> = listed().into_iter().map(|(_, p, _)| p).collect();
    let routes: BTreeSet<String> = routes().into_iter().map(|(_, p)| p).collect();
    let mut used = Vec::new();
    read(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut used,
    );
    let missing: Vec<_> = used
        .iter()
        .filter(|(_, p)| routes.contains(p) && !listed.contains(p))
        .collect();
    assert!(missing.is_empty(), "not in src/calls.rs: {missing:?}");
}
