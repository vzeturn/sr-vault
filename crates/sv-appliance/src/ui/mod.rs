//! Screens of installer and console. The flows are written once against [`Ui`]; there is a full screen form (ratatui, tty1) and a
//! plain text form (serial line), and tests answer from a script.
mod plain;
mod tui;

pub use plain::Plain;
pub use tui::Tui;

use serde::{Deserialize, Serialize};
use std::io;
use std::time::{Duration, Instant};

/// How long secrets that were typed wait for the next key.
const HELD: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lang {
    #[default]
    Vi,
    En,
}
impl Lang {
    pub fn t<'a>(self, vi: &'a str, en: &'a str) -> &'a str {
        match self {
            Lang::Vi => vi,
            Lang::En => en,
        }
    }
}

pub trait Ui {
    /// Language of the fixed texts, such as the line with the keys.
    fn language(&mut self, _: Lang) {}
    /// Shows `view` (made again now and then) and a list; gives the index of the choice. None: `view` gave None, which says
    /// that the list no longer fits, and nothing was chosen. `view` is told whether a key was pressed since it was made last.
    fn menu_while(
        &mut self,
        title: &str,
        view: &mut dyn FnMut(bool) -> Option<Vec<String>>,
        items: &[String],
    ) -> io::Result<Option<usize>>;
    /// The same with a list that always fits.
    fn menu(
        &mut self,
        title: &str,
        view: &mut dyn FnMut() -> Vec<String>,
        items: &[String],
    ) -> io::Result<usize> {
        loop {
            if let Some(n) = self.menu_while(title, &mut |_| Some(view()), items)? {
                return Ok(n);
            }
        }
    }
    /// One line of text. None: the person went back.
    fn input(
        &mut self,
        title: &str,
        hint: &[String],
        start: &str,
        secret: bool,
    ) -> io::Result<Option<String>>;
    /// Shows text until Enter.
    fn message(&mut self, title: &str, lines: &[String]) -> io::Result<()>;
    /// Takes what was shown off the screen.
    fn clear(&mut self) -> io::Result<()> {
        Ok(())
    }
    /// Shows text and goes on.
    fn progress(&mut self, title: &str, line: &str) -> io::Result<()>;
    /// While it is on, every screen that waits for a person ends with `TimedOut` after `HELD` without a key.
    /// See [`held`]. No default: a form without it would let secrets wait for ever.
    fn end_when_idle(&mut self, on: bool);
}

/// Runs a step that holds what several people typed. When nobody is at the keys any more the step ends with an error,
/// so all it holds is dropped and wiped. None: the person went back, or nobody was there.
pub fn held<T>(
    ui: &mut dyn Ui,
    l: Lang,
    title: &str,
    step: impl FnOnce(&mut dyn Ui) -> io::Result<Option<T>>,
) -> io::Result<Option<T>> {
    ui.end_when_idle(true);
    let done = step(ui);
    ui.end_when_idle(false);
    match done {
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            ui.clear()?;
            let text = l.t(
                "! Không ai bấm phím trong 5 phút, nên bước này đã dừng và những gì đã nhập đã bị xóa. Chưa có gì thay đổi. Hãy làm lại từ đầu.",
                "! Nobody pressed a key for 5 minutes, so this step has ended and what was typed is gone. Nothing was changed. Start it again.",
            );
            ui.message(title, &[text.into()])?;
            Ok(None)
        }
        done => done,
    }
}

/// Since when nobody has pressed a key, while that counts.
#[derive(Default)]
struct Idle(Option<Instant>);
impl Idle {
    fn set(&mut self, on: bool) {
        self.0 = on.then(Instant::now);
    }
    fn key(&mut self) {
        self.set(self.0.is_some());
    }
    fn over(&self, now: Instant) -> bool {
        self.0
            .is_some_and(|since| now.saturating_duration_since(since) >= HELD)
    }
}

/// Asks until `parse` accepts the text.
pub fn ask<T>(
    ui: &mut dyn Ui,
    title: &str,
    hint: &[String],
    start: &str,
    parse: &dyn Fn(&str) -> Result<T, String>,
) -> io::Result<Option<T>> {
    let (mut start, mut hint_now) = (start.to_owned(), hint.to_vec());
    loop {
        let Some(text) = ui.input(title, &hint_now, &start, false)? else {
            return Ok(None);
        };
        match parse(text.trim()) {
            Ok(v) => return Ok(Some(v)),
            Err(e) => {
                hint_now = hint.to_vec();
                hint_now.push(format!("! {e}"));
                start = text;
            }
        }
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::collections::VecDeque;

    /// Answers from a list: a number for menus, text for inputs, "<back>" for going back, "<wait>" for nobody at the keys:
    /// the menu is shown again, or the screen ends when secrets are held. "<key>": a key that chooses nothing.
    #[derive(Default)]
    pub struct Script {
        pub answers: VecDeque<String>,
        pub seen: Vec<String>,
        pub held: bool,
    }
    impl Script {
        pub fn new(a: &[&str]) -> Self {
            Self {
                answers: a.iter().map(ToString::to_string).collect(),
                seen: vec![],
                held: false,
            }
        }
        fn next(&mut self) -> io::Result<String> {
            let answer = self
                .answers
                .pop_front()
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            if self.held && answer == "<wait>" {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(answer)
        }
    }
    impl Ui for Script {
        fn menu_while(
            &mut self,
            title: &str,
            view: &mut dyn FnMut(bool) -> Option<Vec<String>>,
            items: &[String],
        ) -> io::Result<Option<usize>> {
            let mut pressed = false;
            loop {
                let Some(lines) = view(pressed) else {
                    return Ok(None);
                };
                self.seen
                    .push(format!("{title}|{}|{}", lines.join("|"), items.join("|")));
                let answer = self.next()?;
                pressed = answer == "<key>";
                if answer != "<wait>" && !pressed {
                    return Ok(Some(answer.parse().unwrap()));
                }
            }
        }
        fn input(
            &mut self,
            title: &str,
            hint: &[String],
            start: &str,
            _secret: bool,
        ) -> io::Result<Option<String>> {
            self.seen
                .push(format!("{title}|{}|{start}", hint.join("|")));
            let a = self.next()?;
            Ok((a != "<back>").then_some(a))
        }
        fn message(&mut self, title: &str, lines: &[String]) -> io::Result<()> {
            self.seen.push(format!("{title}|{}", lines.join("|")));
            Ok(())
        }
        fn clear(&mut self) -> io::Result<()> {
            self.seen.push("clear".into());
            Ok(())
        }
        fn progress(&mut self, title: &str, line: &str) -> io::Result<()> {
            self.seen.push(format!("{title}|{line}"));
            Ok(())
        }
        fn end_when_idle(&mut self, on: bool) {
            self.held = on;
        }
    }

    #[test]
    fn only_time_without_a_key_counts_and_only_while_secrets_are_held() {
        let mut idle = Idle::default();
        let long = Instant::now() + HELD * 2;
        assert!(!idle.over(long));
        idle.key();
        assert!(!idle.over(long), "a key does not switch it on");
        idle.set(true);
        assert!(idle.over(long) && !idle.over(Instant::now()));
        idle.0 = Instant::now().checked_sub(HELD);
        assert!(idle.over(Instant::now()));
        idle.key();
        assert!(!idle.over(Instant::now()));
        idle.set(false);
        assert!(!idle.over(long));
    }
}
