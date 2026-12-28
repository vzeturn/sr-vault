//! Screens of installer and console. The flows are written once against [`Ui`]; there is a full screen form (ratatui, tty1) and a
//! plain text form (serial line), and tests answer from a script.
mod plain;
mod tui;

pub use plain::Plain;
pub use tui::Tui;

use serde::{Deserialize, Serialize};
use std::io;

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
    /// that the list no longer fits, and nothing was chosen.
    fn menu_while(
        &mut self,
        title: &str,
        view: &mut dyn FnMut() -> Option<Vec<String>>,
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
            if let Some(n) = self.menu_while(title, &mut || Some(view()), items)? {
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

    /// Answers from a list: a number for menus, text for inputs, "<back>" for going back, "<wait>" for nobody at the keys.
    #[derive(Default)]
    pub struct Script {
        pub answers: VecDeque<String>,
        pub seen: Vec<String>,
    }
    impl Script {
        pub fn new(a: &[&str]) -> Self {
            Self {
                answers: a.iter().map(ToString::to_string).collect(),
                seen: vec![],
            }
        }
        fn next(&mut self) -> io::Result<String> {
            self.answers
                .pop_front()
                .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
        }
    }
    impl Ui for Script {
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
                self.seen
                    .push(format!("{title}|{}|{}", lines.join("|"), items.join("|")));
                let answer = self.next()?;
                if answer != "<wait>" {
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
    }
}
