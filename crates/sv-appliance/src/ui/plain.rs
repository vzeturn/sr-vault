//! Text form for a serial line: numbers for choices, an empty line shows the state again.
use super::Ui;
use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
use std::io::{self, BufRead, Write, stdin, stdout};

#[derive(Default)]
pub struct Plain;

/// Input lines longer than this are cut: nothing here needs more.
const MAX: usize = 1024;

fn say(text: &str) -> io::Result<()> {
    let mut o = stdout().lock();
    // A terminal in raw or odd mode still gets proper lines.
    for l in text.split('\n') {
        let clean: String = l.chars().filter(|c| !c.is_control()).collect();
        write!(o, "{clean}\r\n")?;
    }
    o.flush()
}

fn line() -> io::Result<String> {
    let mut s = String::new();
    if stdin().lock().read_line(&mut s)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(s.trim_end_matches(['\r', '\n'])
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX)
        .collect())
}

fn prompt(p: &str) -> io::Result<()> {
    let mut o = stdout().lock();
    write!(o, "{p}> ")?;
    o.flush()
}

fn hidden() -> io::Result<String> {
    let old = tcgetattr(stdin()).ok();
    if let Some(t) = &old {
        let mut quiet = t.clone();
        quiet.local_flags.remove(LocalFlags::ECHO);
        tcsetattr(stdin(), SetArg::TCSANOW, &quiet)?;
    }
    let l = line();
    if let Some(t) = &old {
        tcsetattr(stdin(), SetArg::TCSANOW, t)?;
        say("")?;
    }
    l
}

impl Ui for Plain {
    fn menu_while(
        &mut self,
        title: &str,
        view: &mut dyn FnMut() -> Option<Vec<String>>,
        items: &[String],
    ) -> io::Result<Option<usize>> {
        loop {
            let Some(lines) = view() else {
                return Ok(None);
            };
            say(&format!("\n=== {title} ==="))?;
            for l in lines {
                say(&l)?;
            }
            for (i, item) in items.iter().enumerate() {
                say(&format!(" {}) {item}", i + 1))?;
            }
            prompt("#")?;
            if let Ok(n) = line()?.trim().parse::<usize>()
                && (1..=items.len()).contains(&n)
            {
                return Ok(Some(n - 1));
            }
        }
    }
    fn input(
        &mut self,
        title: &str,
        hint: &[String],
        start: &str,
        secret: bool,
    ) -> io::Result<Option<String>> {
        say(&format!("\n--- {title} ---"))?;
        for h in hint {
            say(h)?;
        }
        prompt(
            if start.is_empty() {
                String::new()
            } else {
                format!("[{start}] ")
            }
            .as_str(),
        )?;
        let l = if secret { hidden()? } else { line()? };
        Ok(match l.as_str() {
            "<" => None,
            "" => Some(start.to_owned()),
            _ => Some(l),
        })
    }
    fn message(&mut self, title: &str, lines: &[String]) -> io::Result<()> {
        self.progress(title, &lines.join("\n"))?;
        prompt("Enter")?;
        line().map(drop)
    }
    fn clear(&mut self) -> io::Result<()> {
        // The screen and what has scrolled away.
        let mut o = stdout().lock();
        o.write_all(b"\x1b[2J\x1b[3J\x1b[H")?;
        o.flush()
    }
    fn progress(&mut self, title: &str, text: &str) -> io::Result<()> {
        say(&format!("* {title}: {text}"))
    }
}
