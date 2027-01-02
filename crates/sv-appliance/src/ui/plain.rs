//! Text form for a serial line: numbers for choices, an empty line shows the state again.
use super::Ui;
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::termios::{FlushArg, LocalFlags, SetArg, tcflush, tcgetattr, tcsetattr};
use std::io::{self, BufRead, Write, stdin, stdout};
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Plain {
    /// How long a line may take while secrets are held.
    limit: Option<Duration>,
}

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

/// Whether something can be read before the time is over. The end of the input counts as something.
fn comes(from: BorrowedFd<'_>, limit: Duration) -> io::Result<bool> {
    let end = Instant::now() + limit;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        let wait = PollTimeout::try_from(left).unwrap_or(PollTimeout::MAX);
        match poll(&mut [PollFd::new(from, PollFlags::POLLIN)], wait) {
            Ok(0) if left.is_zero() => return Ok(false),
            Ok(0) | Err(Errno::EINTR) => {}
            Ok(_) => return Ok(true),
            Err(e) => return Err(e.into()),
        }
    }
}

fn line(limit: Option<Duration>) -> io::Result<String> {
    if let Some(limit) = limit
        && !comes(stdin().as_fd(), limit)?
    {
        // Half a line that somebody left behind is not the start of the next one.
        let _ = tcflush(stdin(), FlushArg::TCIFLUSH);
        return Err(io::ErrorKind::TimedOut.into());
    }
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

fn hidden(limit: Option<Duration>) -> io::Result<String> {
    let old = tcgetattr(stdin()).ok();
    if let Some(t) = &old {
        let mut quiet = t.clone();
        quiet.local_flags.remove(LocalFlags::ECHO);
        tcsetattr(stdin(), SetArg::TCSANOW, &quiet)?;
    }
    let l = line(limit);
    if let Some(t) = &old {
        tcsetattr(stdin(), SetArg::TCSANOW, t)?;
        say("")?;
    }
    l
}

/// How often the menu looks whether the state has changed. Longer than on a screen: here every change adds lines.
const REFRESH: Duration = Duration::from_secs(3);

/// The menu. It is written again after each line that a person has typed, and `view` is told so; while nobody types, only
/// when the state has changed. `line` gives None when nothing was typed for a while.
fn choose(
    title: &str,
    view: &mut dyn FnMut(bool) -> Option<Vec<String>>,
    items: &[String],
    line: &mut dyn FnMut() -> io::Result<Option<String>>,
) -> io::Result<Option<usize>> {
    let mut pressed = false;
    let mut shown = None;
    loop {
        let Some(lines) = view(pressed) else {
            return Ok(None);
        };
        if pressed || shown.as_ref() != Some(&lines) {
            picture(title, &lines, items)?;
            shown = Some(lines);
        }
        let typed = line()?;
        pressed = typed.is_some();
        if let Some(Ok(n)) = typed.map(|t| t.trim().parse::<usize>())
            && (1..=items.len()).contains(&n)
        {
            return Ok(Some(n - 1));
        }
    }
}

fn picture(title: &str, lines: &[String], items: &[String]) -> io::Result<()> {
    say(&format!("\n=== {title} ==="))?;
    for l in lines {
        say(l)?;
    }
    for (i, item) in items.iter().enumerate() {
        say(&format!(" {}) {item}", i + 1))?;
    }
    prompt("#")
}

impl Ui for Plain {
    fn menu_while(
        &mut self,
        title: &str,
        view: &mut dyn FnMut(bool) -> Option<Vec<String>>,
        items: &[String],
    ) -> io::Result<Option<usize>> {
        let mut since = Instant::now();
        choose(title, view, items, &mut || {
            if comes(stdin().as_fd(), REFRESH)? {
                since = Instant::now();
                return line(self.limit).map(Some);
            }
            match self.limit {
                Some(limit) if since.elapsed() >= limit => Err(io::ErrorKind::TimedOut.into()),
                _ => Ok(None),
            }
        })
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
        let l = if secret {
            hidden(self.limit)?
        } else {
            line(self.limit)?
        };
        Ok(match l.as_str() {
            "<" => None,
            "" => Some(start.to_owned()),
            _ => Some(l),
        })
    }
    fn message(&mut self, title: &str, lines: &[String]) -> io::Result<()> {
        self.progress(title, &lines.join("\n"))?;
        prompt("Enter")?;
        line(self.limit).map(drop)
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
    fn end_when_idle(&mut self, on: bool) {
        self.limit = on.then_some(super::HELD);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_looks_again_while_nobody_types_and_then_takes_the_choice() {
        let mut typed = [None, None, Some("9".to_owned()), Some("2".to_owned())].into_iter();
        let mut asked = vec![];
        let items = ["a".to_owned(), "b".to_owned()];
        let got = choose(
            "t",
            &mut |pressed| {
                asked.push(pressed);
                Some(vec![format!("state {}", asked.len())])
            },
            &items,
            &mut || Ok(typed.next().flatten()),
        );
        assert_eq!(got.ok().flatten(), Some(1));
        assert_eq!(asked, [false, false, false, true]);
    }

    #[test]
    fn the_menu_says_that_a_line_was_typed_and_not_before() {
        let mut typed = ["", "no number", "7", "2"].into_iter();
        let mut told = vec![];
        let mut view = |pressed| {
            told.push(pressed);
            Some(vec![])
        };
        let items = ["one".to_owned(), "two".to_owned()];
        let mut line = || {
            typed
                .next()
                .map(|t| Some(t.to_owned()))
                .ok_or(io::ErrorKind::UnexpectedEof.into())
        };
        let chosen = choose("Console", &mut view, &items, &mut line).unwrap();
        assert_eq!(chosen, Some(1));
        assert_eq!(told, [false, true, true, true]);
    }

    #[test]
    fn a_list_that_no_longer_fits_goes_without_a_key() {
        let mut left = 2;
        let mut view = |_| {
            left -= 1;
            (left > 0).then(Vec::new)
        };
        let got = choose("t", &mut view, &["a".to_owned()], &mut || Ok(None));
        assert_eq!(got.ok(), Some(None));
    }
}
