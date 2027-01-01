//! "Use in code": the code with which an application reads this secret. The server writes it, this page colours it.
use crate::forms::segmented;
use crate::i18n::{L, t};
use crate::icons::Icon;
use crate::state::app;
use crate::ui::{code_block, fetch, icon_text, show};
use crate::util::enc;
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_samples::{Engine, Lang, TokenKind, Way, tokens};
use sv_types::*;

/// The browser remembers the last language.
const CHOSEN: &str = "srv-code-lang";

/// Kinds that can be the account of a database. The rotation says which one, else the person does.
fn may_be_database(kind: SecretKind) -> bool {
    matches!(
        kind,
        SecretKind::Login | SecretKind::ServiceAccount | SecretKind::ConnectionString
    )
}

fn address(id: &str, lang: Lang, way: Way, engine: Option<Engine>) -> String {
    let engine = engine.map_or_else(String::new, |e| format!("&engine={}", e.key()));
    let id = enc(id);
    let (lang, way) = (lang.key(), way.key());
    format!("/secrets/{id}/sample?lang={lang}&way={way}{engine}")
}

fn note(key: &str) -> Option<L> {
    Some(match key {
        "note_machine_keys" => k!(code.note_machine_keys),
        "note_aws_keys" => k!(code.note_aws_keys),
        "note_trust_system" => k!(code.note_trust_system),
        "note_trust_file" => k!(code.note_trust_file),
        "note_trust_java" => k!(code.note_trust_java),
        "note_trust_node" => k!(code.note_trust_node),
        "note_database_address" => k!(code.note_database_address),
        "note_database_trust" => k!(code.note_database_trust),
        "note_database_trust_postgres" => k!(code.note_database_trust_postgres),
        "note_database_trust_file" => k!(code.note_database_trust_file),
        "note_database_trust_system" => k!(code.note_database_trust_system),
        "note_connection_string_tls" => k!(code.note_connection_string_tls),
        "note_form_ado_net" => k!(code.note_form_ado_net),
        "note_form_jdbc" => k!(code.note_form_jdbc),
        "note_form_url" => k!(code.note_form_url),
        "note_form_sqlalchemy" => k!(code.note_form_sqlalchemy),
        "note_form_odbc" => k!(code.note_form_odbc),
        "note_form_go_mysql" => k!(code.note_form_go_mysql),
        "note_form_pdo" => k!(code.note_form_pdo),
        "note_api_address" => k!(code.note_api_address),
        "note_ssh_user" => k!(code.note_ssh_user),
        "note_ssh_agent" => k!(code.note_ssh_agent),
        "note_rotation" => k!(code.note_rotation),
        "note_rotation_fresh" => k!(code.note_rotation_fresh),
        "note_php_keeps" => k!(code.note_php_keeps),
        "note_odbc_driver" => k!(code.note_odbc_driver),
        "note_needs_curl_jq" => k!(code.note_needs_curl_jq),
        "note_needs_powershell_7" => k!(code.note_needs_powershell_7),
        "note_needs_php_84" => k!(code.note_needs_php_84),
        "note_last_version" => k!(code.note_last_version),
        _ => return None,
    })
}

pub fn section(m: &SecretMeta) -> impl IntoView + use<> {
    let known = m.rotation.as_ref().and_then(|r| Engine::of(r.driver));
    let ask = known.is_none() && may_be_database(m.kind);
    let stored = browser::stored(CHOSEN).and_then(|v| Lang::from_key(&v));
    let lang = RwSignal::new(stored.unwrap_or(Lang::CSharp));
    let way = RwSignal::new(Way::Rest);
    let engine = RwSignal::new(None::<Engine>);
    Effect::new(move |_| browser::store(CHOSEN, lang.get().key()));
    let id = m.id.clone();
    let made = fetch::<SecretSample>(move || address(&id, lang.get(), way.get(), engine.get()));
    let langs: Vec<(Lang, L)> = vec![
        (Lang::CSharp, |_| Lang::CSharp.label()),
        (Lang::CSharpFramework, |_| Lang::CSharpFramework.label()),
        (Lang::Java, |_| Lang::Java.label()),
        (Lang::Python, |_| Lang::Python.label()),
        (Lang::Node, |_| Lang::Node.label()),
        (Lang::Go, |_| Lang::Go.label()),
        (Lang::Php, |_| Lang::Php.label()),
        (Lang::Rust, |_| Lang::Rust.label()),
        (Lang::PowerShell, |_| Lang::PowerShell.label()),
        (Lang::Bash, |_| Lang::Bash.label()),
    ];
    view! {
        <section class="use-code">
            <h3>{t!(code.title)}</h3>
            <p class="hint">{t!(code.lead)}</p>
            {segmented(k!(code.lang), lang, langs)}
            {segmented(k!(code.way), way, vec![(Way::Rest, k!(code.way_rest)), (Way::Aws, k!(code.way_aws))])}
            {ask.then(|| segmented(k!(code.engine), engine, vec![
                (None, k!(code.engine_none)),
                (Some(Engine::SqlServer), |_| "SQL Server"),
                (Some(Engine::Postgres), |_| "PostgreSQL"),
                (Some(Engine::MySql), |_| "MySQL"),
            ]))}
            <p>{move || t(if way.get() == Way::Aws { k!(code.way_aws_text) } else { k!(code.way_rest_text) })()}</p>
            {show(made, move |s| sample(lang.get_untracked(), s))}
        </section>
    }
}

pub(crate) fn sample(lang: Lang, s: SecretSample) -> impl IntoView {
    let SecretSample {
        file,
        code,
        install,
        notes,
    } = s;
    let numbers: Vec<String> = (1..=code.lines().count()).map(|n| n.to_string()).collect();
    let parts = coloured(lang, &code);
    let text = StoredValue::new(code);
    let name = StoredValue::new(file.clone());
    view! {
        {(!install.is_empty()).then(|| view! {
            <p class="hint">{t!(code.install)}</p>
            {code_block(Signal::derive(move || install.clone()), false)}
        })}
        <div class="code-actions">
            <code>{file}</code>
            {icon_text("btn small", Icon::Copy, k!(copy), move || app().copy_plain(&text.get_value()))}
            {icon_text("btn small", Icon::Download, k!(download), move || {
                if !browser::save(&name.get_value(), text.get_value().as_bytes()) {
                    app().say(false, k!(err_other));
                }
            })}
        </div>
        <div class="code lines">
            <span class="numbers" aria-hidden="true">{numbers.join("\n")}</span>
            <pre tabindex="0" aria-label=t!(code.code_label)><code>
                {parts.into_iter().map(|(class, piece)| view! { <span class=class>{piece}</span> }).collect_view()}
            </code></pre>
        </div>
        <ul class="hint" aria-label=t!(code.beside)>
            {notes.iter().filter_map(|n| note(n)).map(|l| view! { <li>{t(l)}</li> }).collect_view()}
        </ul>
    }
}

fn class(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Keyword => "tk-keyword",
        TokenKind::String => "tk-string",
        TokenKind::Comment => "tk-comment",
        TokenKind::Type => "tk-type",
        TokenKind::Number => "tk-number",
    }
}

/// The code cut at the borders of the tokens: the class of each piece and its text. Together they are the code.
fn coloured(lang: Lang, code: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let mut at = 0;
    for token in tokens(lang, code) {
        if let (Some(before), Some(piece)) =
            (code.get(at..token.start), code.get(token.start..token.end))
        {
            if !before.is_empty() {
                out.push(("", before.to_owned()));
            }
            out.push((class(token.kind), piece.to_owned()));
            at = token.end;
        }
    }
    if let Some(rest) = code.get(at..).filter(|r| !r.is_empty()) {
        out.push(("", rest.to_owned()));
    }
    out
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::i18n::{EN, VI};
    use sv_samples::{Impossible, Note, Request, sample};

    fn code_of(lang: Lang, way: Way, rotating: bool) -> (String, Vec<Note>) {
        let made = sample(&Request {
            lang,
            way,
            kind: SecretKind::Login,
            engine: Some(Engine::Postgres),
            origin: "https://vault.corp.example",
            name: "erp/prod/sql-app",
            fields: &["username", "password"],
            rotating,
        })
        .expect("a login has a sample in every language");
        (made.code, made.notes)
    }

    #[test]
    fn the_colours_keep_the_code_as_it_is() {
        for lang in Lang::ALL {
            for way in Way::ALL {
                let (code, _) = code_of(*lang, *way, true);
                let parts = coloured(*lang, &code);
                let joined: String = parts.iter().map(|(_, s)| s.as_str()).collect();
                assert_eq!(joined, code);
                assert!(parts.iter().any(|(c, _)| !c.is_empty()), "{lang:?}");
            }
        }
    }

    #[test]
    fn every_note_and_every_reason_has_a_sentence() {
        for n in Note::ALL {
            let l = note(n.key()).unwrap_or_else(|| panic!("no sentence for {}", n.key()));
            assert!(!l(&VI).is_empty() && !l(&EN).is_empty());
        }
        for why in [
            Impossible::Origin,
            Impossible::Name,
            Impossible::FieldName,
            Impossible::MissingField("password"),
            Impossible::EngineDoesNotFit,
            Impossible::ConnectionStringIsArgument,
            Impossible::BinaryValue,
        ] {
            assert!(crate::is_known(why.key()), "{}", why.key());
        }
    }

    /// The server reads exactly these words (crates/sv-server/src/routes/use_in_code.rs).
    #[test]
    fn the_address_holds_the_id_and_fixed_words_only() {
        assert_eq!(
            address(
                "a b?c",
                Lang::CSharpFramework,
                Way::Aws,
                Some(Engine::SqlServer)
            ),
            "/secrets/a%20b%3Fc/sample?lang=csharp_framework&way=aws&engine=sql_server"
        );
        assert_eq!(
            address("s-1", Lang::Go, Way::Rest, None),
            "/secrets/s-1/sample?lang=go&way=rest"
        );
    }
}
