#![allow(clippy::unwrap_used, clippy::panic)]
use crate::*;
use std::collections::BTreeSet;

const ORIGIN: &str = "https://vault.corp.example";
const NAME: &str = "erp/prod/sql-app";
const KINDS: [SecretKind; 8] = [
    SecretKind::Login,
    SecretKind::ServiceAccount,
    SecretKind::ConnectionString,
    SecretKind::ApiKey,
    SecretKind::Certificate,
    SecretKind::SshKey,
    SecretKind::KeyValue,
    SecretKind::Note,
];
const ENGINES: [Option<Engine>; 4] = [
    None,
    Some(Engine::SqlServer),
    Some(Engine::Postgres),
    Some(Engine::MySql),
];

fn plain(lang: Lang, way: Way) -> Request<'static> {
    Request {
        lang,
        way,
        kind: SecretKind::Login,
        engine: None,
        origin: ORIGIN,
        name: NAME,
        fields: &[],
        rotating: false,
    }
}

/// Every combination that the UI can ask for.
fn all() -> Vec<Request<'static>> {
    let mut out = Vec::new();
    for &lang in Lang::ALL {
        for &way in Way::ALL {
            for kind in KINDS {
                for engine in ENGINES {
                    for rotating in [false, true] {
                        let r = plain(lang, way);
                        out.push(Request {
                            kind,
                            engine,
                            rotating,
                            ..r
                        });
                    }
                }
            }
        }
    }
    out
}

#[test]
fn every_combination_has_code_or_a_reason() {
    let (mut made, mut refused) = (0, 0);
    for r in all() {
        let database = matches!(
            r.kind,
            SecretKind::Login | SecretKind::ServiceAccount | SecretKind::ConnectionString
        );
        let string = r.kind == SecretKind::ConnectionString && r.engine.is_some();
        let expected = match () {
            _ if r.engine.is_some() && !database => Err(Impossible::EngineDoesNotFit),
            _ if string && r.lang == Lang::Bash => Err(Impossible::ConnectionStringIsArgument),
            _ => Ok(()),
        };
        let s = sample(&r);
        assert_eq!(s.as_ref().map(|_| ()).map_err(|e| *e), expected, "{r:?}");
        let Ok(s) = s else {
            refused += 1;
            continue;
        };
        made += 1;
        assert!(
            s.code.len() > 200 && !s.file.is_empty() && !s.notes.is_empty(),
            "{r:?}"
        );
        assert!(s.code.ends_with('\n') && !s.code.ends_with("\n\n"), "{r:?}");
        assert!(
            s.code.lines().all(|l| l == l.trim_end()),
            "{r:?}: space at the end of a line"
        );
        assert!(
            !s.code.contains("\n\n\n\n") && !s.code.contains(['«', '»', '§']),
            "{r:?}"
        );
        let text = s.code.to_lowercase();
        for off in [
            "verify=false",
            "--insecure",
            " -k ",
            "rejectunauthorized",
            "insecureskipverify: true",
            "trustservercertificate",
            "skipcertificatecheck",
            "servercertificatecustomvalidation",
            "danger_accept",
            "trust_cert",
            "certificateverify",
            "nocheck",
        ] {
            assert!(!text.contains(off), "{r:?}: {off}");
        }
        // No sample shows anything, so none shows a value. In bash the one way to jq without a file on the disk (a
        // here-string is a file in old versions) and without an argument that others see is a pipe from printf.
        let quiet = text.replace("printf '%s' \"$values\" | jq", "");
        assert!(!text.contains("<<<"), "{r:?}: a here-string");
        for out in [
            "console.",
            "system.out",
            "system.err",
            "print",
            "echo",
            "write-host",
            "write-output",
            "var_dump",
            "dbg!",
            "/dev/tty",
            "log.",
        ] {
            assert!(!quiet.contains(out), "{r:?}: {out}");
        }
        let keys = match r.way {
            Way::Rest => Note::MachineKeys,
            Way::Aws => Note::AwsKeys,
        };
        assert!(s.notes.contains(&keys), "{r:?}");
        assert_eq!(
            s.code.contains("SRV_SECRET_ID"),
            r.way == Way::Rest,
            "{r:?}"
        );
        let unique: BTreeSet<_> = s.notes.iter().collect();
        assert_eq!(unique.len(), s.notes.len(), "{r:?}: a note twice");
    }
    // 17 of the 32 pairs of type and engine fit, in 10 languages, 2 ways, with and without rotation.
    // Bash has no code for the connection strings of the 3 engines.
    assert_eq!((made, refused), (17 * 40 - 3 * 4, 15 * 40 + 3 * 4));
}

#[test]
fn a_secret_under_rotation_is_kept_and_read_again() {
    for r in all().into_iter().filter(|r| !r.rotating) {
        let (Ok(once), Ok(kept)) = (
            sample(&r),
            sample(&Request {
                rotating: true,
                ..r
            }),
        ) else {
            continue;
        };
        let has = |s: &Sample| {
            s.notes.contains(&Note::Rotation) || s.notes.contains(&Note::RotationFresh)
        };
        assert!(!has(&once) && has(&kept), "{r:?}");
        assert!(
            kept.code.to_lowercase().contains("fresh")
                && !once.code.to_lowercase().contains("fresh"),
            "{r:?}"
        );
        assert_eq!(once.file, kept.file);
        assert_eq!(once.install, kept.install, "{r:?}");
    }
}

/// At VerifyFull MySqlConnector refuses a database whose CA has no revocation list. The CA of a closed network seldom
/// has one, so the code of C# does not ask for it, and that of PowerShell, which cannot, says so.
#[test]
fn a_ca_without_a_revocation_list_is_thought_of() {
    let all = all();
    let mut seen = 0;
    for r in all.iter().filter(|r| r.engine == Some(Engine::MySql)) {
        let Ok(s) = sample(r) else { continue };
        let has = match r.lang {
            Lang::CSharp | Lang::CSharpFramework => {
                s.code.contains("SkipCertificateRevocationCheck = true")
                    || s.code.contains("Skip Certificate Revocation Check=true")
            }
            Lang::PowerShell => s.code.contains("revocation list"),
            _ => continue,
        };
        assert!(has, "{r:?}");
        seen += 1;
    }
    assert_eq!(seen, 3 * 3 * 2 * 2);
}

/// Texts that try to leave their string, one trick each.
const HOSTILE: [&str; 14] = [
    "a'; whoami #\"$(x)`",
    "it's",
    "say \"hi\"",
    r"back\slash\",
    r#"\"); evil("#,
    "$HOME ${HOME} $(id) `id`",
    "%PATH% %s {0} {name} {{x}}",
    "«ORIGIN»«NAME»",
    "\u{2018}typographic\u{2019} \u{201a}quotes\u{201b}",
    "' -- */ /* <# #> // #",
    r"\(.password) \u0022 \x22",
    "@{evil}!!",
    "t\u{ea}n b\u{ed} m\u{1ead}t \u{1f511}",
    "?a=b&c=d#e+f;g",
];

#[test]
fn a_name_stays_one_string() {
    let kinds = |s: &Sample| s.tokens.iter().map(|t| t.kind).collect::<Vec<_>>();
    for &lang in Lang::ALL {
        for &way in Way::ALL {
            for rotating in [false, true] {
                let r = Request {
                    fields: &["x"],
                    name: "y",
                    rotating,
                    ..plain(lang, way)
                };
                let usual = sample(&r).unwrap();
                for text in HOSTILE {
                    let s = sample(&Request {
                        // No name has an empty part.
                        name: &text.replace("//", "/ /"),
                        fields: &[text],
                        ..r
                    })
                    .unwrap();
                    assert_eq!(
                        kinds(&s),
                        kinds(&usual),
                        "{lang:?} {way:?} {text}\n{}",
                        s.code
                    );
                    // The field is there as a whole, inside one string.
                    let literal = escape::quote(lang, text);
                    let at = s.code.find(&literal).unwrap();
                    let end = at + literal.len();
                    assert!(
                        s.tokens
                            .iter()
                            .any(|t| t.kind == TokenKind::String && t.start == at && t.end == end),
                        "{lang:?} {way:?} {text}\n{}",
                        s.code
                    );
                }
            }
        }
    }
}

#[test]
fn quotes_of_each_language() {
    let nasty = "a'b\"c\\d$e\u{2019}";
    let double = "\"a'b\\\"c\\\\d$e\u{2019}\"";
    for &lang in Lang::ALL {
        let expected = match lang {
            Lang::PowerShell => "'a''b\"c\\d$e\u{2019}\u{2019}'",
            Lang::Bash => r#"'a'\''b"c\d$e’'"#,
            Lang::Php => r#"'a\'b"c\\d$e’'"#,
            _ => double,
        };
        assert_eq!(escape::quote(lang, nasty), expected, "{lang:?}");
    }
    assert_eq!(
        escape::path("a b/c+d@e=f'g%/\u{ea}"),
        "a%20b/c%2Bd%40e%3Df%27g%25/%C3%AA"
    );
}

#[test]
fn names_that_no_secret_can_have_are_refused() {
    let r = plain(Lang::Python, Way::Rest);
    let long = "x".repeat(513);
    for name in [
        "",
        " ",
        "/",
        "a//b",
        "/a",
        "a/",
        "a/../b",
        "./a",
        "..",
        "a\nb",
        "a\0b",
        "a\rb",
        "a\u{85}b",
        "a\u{2028}b",
        "a\u{202e}b",
        "a\u{200b}b",
        "a\u{feff}",
        "\u{1b}[31m",
        &long,
    ] {
        assert_eq!(
            sample(&Request { name, ..r }),
            Err(Impossible::Name),
            "{name:?}"
        );
    }
    for field in ["", "\t", "a\nb", "a\u{2066}b"] {
        let e = sample(&Request {
            fields: &["ok", field],
            ..r
        });
        assert_eq!(e, Err(Impossible::FieldName), "{field:?}");
    }
}

#[test]
fn only_an_https_address_is_an_origin() {
    let r = plain(Lang::Bash, Way::Rest);
    for origin in [
        "https://v",
        "https://vault.corp.example",
        "https://10.0.0.1:8443",
        "https://[fd00::1]",
        "https://[fd00::1]:443",
        "https://vault.corp.example/",
    ] {
        let s = sample(&Request { origin, ..r }).unwrap();
        assert!(
            s.code.contains(&format!(
                "'{}/api/v1/auth/machine'",
                origin.trim_end_matches('/')
            )),
            "{origin}"
        );
    }
    for origin in [
        "",
        "http://v",
        "https://",
        "https:///",
        "https://a b",
        "https://a'b",
        "https://u:p@v",
        "https://v/x",
        "https://v?x",
        "https://v:0",
        "https://v:99999",
        "https://v:+1",
        "https://v:",
        "https://[::1",
        "https://[]",
        "https://:443",
        "https://v//",
        "https://v\"",
        "javascript:alert(1)",
        "https://v$(x)",
    ] {
        assert_eq!(
            sample(&Request { origin, ..r }),
            Err(Impossible::Origin),
            "{origin:?}"
        );
    }
}

#[test]
fn a_field_that_the_type_needs_must_be_there() {
    let r = Request {
        kind: SecretKind::SshKey,
        fields: &["public_key"],
        ..plain(Lang::Go, Way::Aws)
    };
    assert_eq!(sample(&r), Err(Impossible::MissingField("private_key")));
    let r = Request {
        engine: Some(Engine::MySql),
        fields: &["username"],
        ..plain(Lang::Go, Way::Aws)
    };
    assert_eq!(sample(&r), Err(Impossible::MissingField("password")));
    // Without an engine the fields are returned by name, whatever they are.
    assert!(
        sample(&Request { engine: None, ..r })
            .unwrap()
            .code
            .contains("\"username\"")
    );
}

#[test]
fn values_that_aws_clients_stored() {
    for &lang in Lang::ALL {
        let r = Request {
            fields: &["SecretString"],
            kind: SecretKind::KeyValue,
            ..plain(lang, Way::Aws)
        };
        let s = sample(&r).unwrap();
        for parser in [
            "json.loads",
            "JSON.parse",
            "json.Unmarshal",
            "JsonSerializer",
            "ObjectMapper",
            "json_decode",
            "from_str",
            "ConvertFrom-Json",
        ] {
            assert!(!s.code.contains(parser), "{lang:?}: plain text is not JSON");
        }
        let r = Request {
            fields: &["SecretBinary"],
            ..r
        };
        assert_eq!(sample(&r), Err(Impossible::BinaryValue));
        assert!(
            sample(&Request {
                way: Way::Rest,
                ..r
            })
            .is_ok()
        );
    }
}

#[test]
fn colours_are_in_order_and_on_whole_letters() {
    for r in all() {
        let Ok(s) = sample(&r) else { continue };
        let mut end = 0;
        for t in &s.tokens {
            assert!(t.start >= end && t.end > t.start, "{r:?} {t:?}");
            assert!(s.code.get(t.start..t.end).is_some(), "{r:?} {t:?}");
            end = t.end;
        }
        let texts = |k: TokenKind| {
            s.tokens
                .iter()
                .filter(move |t| t.kind == k)
                .map(|t| &s.code[t.start..t.end])
        };
        assert!(texts(TokenKind::Keyword).count() > 1, "{r:?}");
        assert!(
            texts(TokenKind::String).any(|t| t.contains("vault.corp.example")),
            "{r:?}"
        );
        assert!(
            texts(TokenKind::Number).count() > 0 || r.way == Way::Aws,
            "{r:?}"
        );
        // A string that never ends would swallow the rest.
        assert!(
            texts(TokenKind::String).all(|t| t.lines().count() < 3),
            "{r:?}\n{}",
            s.code
        );
    }
}

#[test]
fn colours_of_small_texts() {
    use TokenKind::*;
    let check = |lang, code: &str, expected: &[(TokenKind, &str)]| {
        let found: Vec<_> = tokens::tokens(lang, code)
            .iter()
            .map(|t| (t.kind, &code[t.start..t.end]))
            .collect();
        assert_eq!(found, expected, "{lang:?} {code}");
    };
    check(
        Lang::Go,
        "x := 10 // y",
        &[(Number, "10"), (Comment, "// y")],
    );
    check(
        Lang::Python,
        "def f(): \"\"\"a \"b\" c\"\"\"",
        &[(Keyword, "def"), (String, "\"\"\"a \"b\" c\"\"\"")],
    );
    check(
        Lang::Bash,
        "echo ${#x} '\\' # y",
        &[(String, "'\\'"), (Comment, "# y")],
    );
    check(
        Lang::PowerShell,
        "Get-Item 'it''s' <# no #>",
        &[(String, "'it''s'"), (Comment, "<# no #>")],
    );
    check(
        Lang::Rust,
        "fn f<'a>(x: &'a str)",
        &[(Keyword, "fn"), (Type, "str")],
    );
    check(
        Lang::CSharp,
        "return new HttpClient();",
        &[(Keyword, "return"), (Keyword, "new"), (Type, "HttpClient")],
    );
    check(
        Lang::Node,
        "`a${b}` /* no end",
        &[(String, "`a${b}`"), (Comment, "/* no end")],
    );
    check(Lang::Php, "'no end", &[(String, "'no end")]);
    check(Lang::Java, "", &[]);
}

#[test]
fn keys_are_unique_and_stable() {
    let mut keys: Vec<_> = Note::ALL.iter().map(|n| n.key()).collect();
    keys.extend(Lang::ALL.iter().map(|l| l.key()));
    keys.extend(Way::ALL.iter().map(|w| w.key()));
    keys.extend(Engine::ALL.iter().map(|e| e.key()));
    let unique: BTreeSet<_> = keys.iter().collect();
    assert_eq!(unique.len(), keys.len());
    assert_eq!(Lang::from_key("go"), Some(Lang::Go));
    assert_eq!(Lang::from_key("cobol"), None);
    assert_eq!(Engine::of(RotationDriver::Mssql), Some(Engine::SqlServer));
    assert_eq!(Engine::of(RotationDriver::Linux), None);
}

/// The container of a language has every package that the samples say to install, with a fixed version.
#[test]
fn every_package_to_install_is_in_a_container() {
    let files = |lang| match lang {
        Lang::CSharp => include_str!("../harness/csharp/packages.props"),
        Lang::CSharpFramework => include_str!("../harness/csharp_framework/packages.props"),
        Lang::Java => include_str!("../harness/java/pom.xml"),
        Lang::Python => include_str!("../harness/python/requirements.txt"),
        Lang::Node => include_str!("../harness/node/package.json"),
        Lang::Go => include_str!("../harness/go/go.mod"),
        Lang::Php => concat!(
            include_str!("../harness/php/composer.json"),
            include_str!("../harness/php/Dockerfile")
        ),
        Lang::Rust => include_str!("../harness/rust/Cargo.toml"),
        Lang::PowerShell => include_str!("../harness/powershell/Dockerfile"),
        Lang::Bash => include_str!("../harness/bash/Dockerfile"),
    };
    let mut seen = 0;
    for r in all() {
        let Ok(s) = sample(&r) else { continue };
        for word in s.install.split_whitespace() {
            let word = word.trim_matches('"').split('[').next().unwrap();
            let command = [
                "dotnet",
                "add",
                "package",
                "pip",
                "install",
                "npm",
                "go",
                "get",
                "composer",
                "require",
                "pecl",
                "cargo",
                "Install-PSResource",
                "apt-get",
                "snap",
                "--classic",
                "--version",
                "--features",
                "--no-default-features",
            ];
            // Features of crates are proven by the run itself.
            if command.contains(&word)
                || (r.lang == Lang::Rust
                    && (word.contains(',') || ["json", "full", "derive", "compat"].contains(&word)))
            {
                continue;
            }
            let word = match word {
                "github.com/microsoft/go-sqlcmd/cmd/modern@latest" => "go-sqlcmd",
                "aws-cli" => "awscli",
                w => w,
            };
            assert!(
                files(r.lang).contains(word),
                "{:?}: {word} of {:?}",
                r.lang,
                s.install
            );
            seen += 1;
        }
    }
    assert!(seen > 300);
}

/// docs/adr/0002: nothing that builds the product may name the folder with the drivers in other languages.
#[test]
fn the_drivers_are_never_shipped() {
    fn search(dir: &std::path::Path, found: &mut Vec<String>, seen: &mut usize) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if path.is_dir() {
                if !["target", ".git", ".github", "docs", "sv-samples"].contains(&name) {
                    search(&path, found, seen);
                }
            } else if let Ok(text) = std::fs::read_to_string(&path)
                // Permits of local tools, which are not in the repository.
                && !name.ends_with("-allow")
            {
                *seen += 1;
                if text.contains("sv-samples/harness") {
                    found.push(path.display().to_string());
                }
            }
        }
    }
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let (mut found, mut seen) = (Vec::new(), 0);
    search(std::path::Path::new(root), &mut found, &mut seen);
    assert!(seen > 10, "the search saw nothing");
    assert_eq!(found, Vec::<String>::new());
    assert!(include_str!("../Cargo.toml").contains("exclude = [\"harness\"]"));
}
