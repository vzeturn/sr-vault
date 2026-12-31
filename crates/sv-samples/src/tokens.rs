//! A small reader for the colours. It knows comments, strings, numbers, keywords and type names of the ten languages,
//! as far as the samples use them. No library of the browser is needed.
use crate::Lang;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Keyword,
    String,
    Comment,
    Type,
    Number,
}

/// The bytes start..end of the code have this colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub start: usize,
    pub end: usize,
}

const CSHARP: &str = "as async await bool byte case catch char class const default do else false finally for foreach get if in int is \
    long namespace new null object out private protected public readonly record ref return sealed static string switch this throw \
    true try typeof using var void volatile when while";
const JAVA: &str = "boolean break byte case catch char class const else enum extends false final finally for if implements import \
    int interface long new null package private protected public record return static switch this throw throws true try var void \
    volatile while";
const PYTHON: &str = "and as assert async await break class continue def del elif else except False finally for from global if \
    import in is lambda None not or pass raise return True try while with yield";
const NODE: &str = "any as async await boolean break case catch class const continue default else export extends false finally for \
    from function if import in instanceof interface let new null number of return string switch this throw true try type typeof \
    undefined unknown var void while";
const GO: &str = "break case chan const continue default defer else false for func go goto if import interface map nil package range \
    return select struct switch true type var";
const PHP: &str = "and array as bool break case catch class const continue declare default echo else false finally fn for foreach \
    function global if instanceof int match namespace new null or private protected public require return static string switch \
    throw true try use void while";
const RUST: &str = "as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move \
    mut pub ref return self static struct super trait true type unsafe use where while";
const POWERSHELL: &str = "begin break catch continue do else elseif end finally for foreach function if in param process return \
    switch throw trap try until while";
const BASH: &str = "break case continue declare do done elif else esac exit export fi for function if in local readonly return set \
    shift then while";

/// Type names in small letters.
const GO_TYPES: &str = "any bool byte error float64 int int64 rune string uint16";
const RUST_TYPES: &str = "bool char f64 i32 i64 str u16 u32 u64 u8 usize";
const PYTHON_TYPES: &str = "bool bytes dict float int list str tuple";

struct Look {
    line_comment: &'static [&'static str],
    block_comment: Option<(&'static str, &'static str)>,
    quotes: &'static str,
    keywords: &'static str,
    types: &'static str,
    /// A name that starts with a capital letter is a type.
    capital_types: bool,
    /// Backslash escapes the next character in strings with this quote.
    escapes: &'static str,
}

const C_LIKE: Look = Look {
    line_comment: &["//"],
    block_comment: Some(("/*", "*/")),
    quotes: "\"'",
    keywords: "",
    types: "",
    capital_types: true,
    escapes: "\"'`",
};
const SCRIPT: Look = Look {
    line_comment: &["#"],
    block_comment: None,
    capital_types: false,
    ..C_LIKE
};

fn look(lang: Lang) -> Look {
    match lang {
        Lang::CSharp | Lang::CSharpFramework => Look {
            keywords: CSHARP,
            ..C_LIKE
        },
        Lang::Java => Look {
            keywords: JAVA,
            ..C_LIKE
        },
        Lang::Node => Look {
            keywords: NODE,
            quotes: "\"'`",
            ..C_LIKE
        },
        Lang::Go => Look {
            keywords: GO,
            types: GO_TYPES,
            capital_types: false,
            ..C_LIKE
        },
        Lang::Php => Look {
            line_comment: &["//", "#"],
            keywords: PHP,
            ..C_LIKE
        },
        Lang::Rust => Look {
            keywords: RUST,
            types: RUST_TYPES,
            quotes: "\"",
            ..C_LIKE
        },
        Lang::Python => Look {
            keywords: PYTHON,
            types: PYTHON_TYPES,
            capital_types: true,
            ..SCRIPT
        },
        Lang::PowerShell => Look {
            block_comment: Some(("<#", "#>")),
            keywords: POWERSHELL,
            escapes: "",
            ..SCRIPT
        },
        Lang::Bash => Look {
            keywords: BASH,
            escapes: "\"",
            ..SCRIPT
        },
    }
}

pub fn tokens(lang: Lang, code: &str) -> Vec<Token> {
    let look = look(lang);
    let mut out: Vec<Token> = Vec::new();
    let mut at = 0;
    let mut before = '\n';
    while let Some(c) = code[at..].chars().next() {
        let rest = &code[at..];
        let (kind, len) = next(lang, &look, rest, c, before);
        if let Some(kind) = kind {
            // Two strings without a space between them are one: 'it''s'.
            if let Some(last) = out.last_mut()
                && (last.kind, kind, last.end) == (TokenKind::String, TokenKind::String, at)
            {
                last.end = at + len;
            } else {
                out.push(Token {
                    kind,
                    start: at,
                    end: at + len,
                });
            }
        }
        before = code[..at + len].chars().next_back().unwrap_or('\n');
        at += len;
    }
    out
}

/// The kind and the length in bytes of what comes next. The length is never 0.
fn next(lang: Lang, look: &Look, rest: &str, c: char, before: char) -> (Option<TokenKind>, usize) {
    // In a shell "#" starts a comment only at the start of a word.
    let comment_here = !matches!(lang, Lang::Bash | Lang::PowerShell) || before.is_whitespace();
    if comment_here && look.line_comment.iter().any(|m| rest.starts_with(m)) {
        return (
            Some(TokenKind::Comment),
            rest.find('\n').unwrap_or(rest.len()),
        );
    }
    if let Some((open, close)) = look.block_comment
        && rest.starts_with(open)
    {
        let end = rest[open.len()..].find(close);
        return (
            Some(TokenKind::Comment),
            end.map_or(rest.len(), |e| e + open.len() + close.len()),
        );
    }
    if rest.starts_with(r#"""""#) && lang == Lang::Python {
        let end = rest[3..].find(r#"""""#);
        return (Some(TokenKind::String), end.map_or(rest.len(), |e| e + 6));
    }
    // 'it'\''s' in Bash
    if lang == Lang::Bash && rest.starts_with(r"\'") {
        return (Some(TokenKind::String), 2);
    }
    if look.quotes.contains(c) {
        return (Some(TokenKind::String), string(look, rest, c));
    }
    if c.is_ascii_digit() {
        let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.');
        return (Some(TokenKind::Number), end.unwrap_or(rest.len()));
    }
    let of_a_name =
        |c: char| c.is_alphanumeric() || c == '_' || (lang == Lang::PowerShell && c == '-');
    if c.is_alphabetic() || c == '_' {
        let len = rest.find(|c| !of_a_name(c)).unwrap_or(rest.len());
        return (word(lang, look, &rest[..len], before, &rest[len..]), len);
    }
    (None, c.len_utf8())
}

fn string(look: &Look, rest: &str, quote: char) -> usize {
    let mut escaped = false;
    for (i, c) in rest.char_indices().skip(1) {
        match c {
            _ if escaped => escaped = false,
            '\\' if look.escapes.contains(quote) => escaped = true,
            _ if c == quote => return i + c.len_utf8(),
            _ => {}
        }
    }
    rest.len()
}

fn word(lang: Lang, look: &Look, word: &str, before: char, after: &str) -> Option<TokenKind> {
    let listed = |list: &str| list.split_whitespace().any(|w| w == word);
    // "$name" is a variable, ".name" a member, "--name" an option.
    if matches!(before, '$' | '.' | '-') || (before == '&' && lang == Lang::Bash) {
        return (look.capital_types && before == '.' && capital(word) && !after.starts_with('('))
            .then_some(TokenKind::Type);
    }
    if listed(look.keywords) {
        // A name of an argument or member may be a keyword elsewhere.
        return Some(TokenKind::Keyword);
    }
    if listed(look.types) || (look.capital_types && capital(word) && !after.starts_with('(')) {
        return Some(TokenKind::Type);
    }
    if look.capital_types
        && capital(word)
        && matches!(
            lang,
            Lang::CSharp | Lang::CSharpFramework | Lang::Java | Lang::Node | Lang::Php
        )
    {
        // "new Name(" and "Name(" of a record are types too, methods of C# in capitals are not.
        return (before == ' ').then_some(TokenKind::Type);
    }
    None
}

/// "Name", not "NAME" and not "name".
fn capital(word: &str) -> bool {
    word.starts_with(|c: char| c.is_ascii_uppercase())
        && word.contains(|c: char| c.is_ascii_lowercase())
}
