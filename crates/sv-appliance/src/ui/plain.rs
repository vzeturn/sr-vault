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

/// The menu. Each picture but the first comes after a line that a person has typed, and `view` is told so.
fn choose(
    title: &str,
    view: &mut dyn FnMut(bool) -> Option<Vec<String>>,
    items: &[String],
    line: &mut dyn FnMut() -> io::Result<String>,
) -> io::Result<Option<usize>> {
    let mut pressed = false;
    loop {
        let Some(lines) = view(pressed) else {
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
        let typed = line()?;
        pressed = true;
        if let Ok(n) = typed.trim().parse::<usize>()
            && (1..=items.len()).contains(&n)
        {
            return Ok(Some(n - 1));
        }
    }
}

impl Ui for Plain {
    fn menu_while(
        &mut self,
        title: &str,
        view: &mut dyn FnMut(bool) -> Option<Vec<String>>,
        items: &[String],
    ) -> io::Result<Option<usize>> {
        choose(title, view, items, &mut || line(self.limit))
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
                .map(str::to_owned)
                .ok_or(io::ErrorKind::UnexpectedEof.into())
        };
        let chosen = choose("Console", &mut view, &items, &mut line).unwrap();
        assert_eq!(chosen, Some(1));
        assert_eq!(told, [false, true, true, true]);
        // Nothing typed any more: the menu does not go on by itself.
        assert!(choose("Console", &mut |_| Some(vec![]), &items, &mut line).is_err());
    }

    #[test]
    fn a_line_that_does_not_come_ends_the_wait() {
        let (from, to) = nix::unistd::pipe().unwrap();
        let short = Duration::from_millis(30);
        let start = Instant::now();
        assert!(!comes(from.as_fd(), short).unwrap());
        assert!(start.elapsed() >= short);
        nix::unistd::write(&to, b"x\n").unwrap();
        assert!(comes(from.as_fd(), Duration::from_secs(60)).unwrap());
        nix::unistd::read(&from, &mut [0; 8]).unwrap();
        // A line that was cut off is an end, not a wait.
        drop(to);
        assert!(comes(from.as_fd(), Duration::from_secs(60)).unwrap());
    }
}
