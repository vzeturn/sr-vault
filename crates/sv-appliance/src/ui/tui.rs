//! Full screen form on the Linux console.
use super::{Idle, Lang, Ui};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Text};
use ratatui::widgets::{Block, List, ListState, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};
use std::io;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const REFRESH: Duration = Duration::from_secs(3);
/// A person who left a password or a form open: go back.
const IDLE: u32 = 100;
const LONGEST: usize = 512;

pub struct Tui {
    terminal: DefaultTerminal,
    pub lang: Lang,
    log: Vec<String>,
    idle: Idle,
}

impl Tui {
    pub fn new(lang: Lang) -> io::Result<Self> {
        Ok(Self {
            terminal: ratatui::try_init()?,
            lang,
            log: vec![],
            idle: Idle::default(),
        })
    }
    /// The next key. Every screen that waits for a person waits here.
    fn key(&mut self, wait: Duration) -> io::Result<Option<KeyEvent>> {
        if event::poll(wait)?
            && let Event::Key(k) = event::read()?
            && k.kind != KeyEventKind::Release
        {
            self.idle.key();
            return Ok(Some(k));
        }
        if self.idle.over(Instant::now()) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(None)
    }
}
impl Drop for Tui {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

fn frame(f: &mut Frame<'_>, title: &str, help: &str) -> Rect {
    let [main, foot] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(f.area());
    let block = Block::bordered()
        .title(format!(" SR Vault - {title} "))
        .border_style(Style::new().fg(Color::Cyan));
    let inner = block.inner(main);
    f.render_widget(block, main);
    f.render_widget(
        Paragraph::new(help).style(Style::new().fg(Color::Gray)),
        foot,
    );
    inner.inner(ratatui::layout::Margin::new(1, 0))
}

fn text(lines: &[String]) -> Text<'_> {
    lines
        .iter()
        .map(|l| {
            if l.starts_with('!') {
                Line::styled(
                    l.as_str(),
                    Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                )
            } else {
                Line::raw(l.as_str())
            }
        })
        .collect()
}

fn rows(lines: &[String], width: u16) -> u16 {
    let w = usize::from(width.max(1));
    u16::try_from(
        lines
            .iter()
            .map(|l| l.chars().count().div_ceil(w).max(1))
            .sum::<usize>(),
    )
    .unwrap_or(u16::MAX)
}

type Draw<'a, S> = &'a mut dyn FnMut(&mut S, &[String], &mut ListState) -> io::Result<()>;
type Key<'a, S> = &'a mut dyn FnMut(&mut S, Duration) -> io::Result<Option<KeyCode>>;

/// The menu on the screen `on`. `view` is asked again after each `refresh`, also while keys are pressed without a pause, and
/// is told whether a person has pressed one since the time before.
fn choose<S>(
    on: &mut S,
    draw: Draw<'_, S>,
    key: Key<'_, S>,
    view: &mut dyn FnMut(bool) -> Option<Vec<String>>,
    count: usize,
    refresh: Duration,
) -> io::Result<Option<usize>> {
    let mut state = ListState::default().with_selected(Some(0));
    let Some(mut lines) = view(false) else {
        return Ok(None);
    };
    let (mut made, mut pressed) = (Instant::now(), false);
    loop {
        draw(on, &lines, &mut state)?;
        let code = key(on, refresh.saturating_sub(made.elapsed()))?;
        pressed |= code.is_some();
        match code {
            Some(KeyCode::Up) => state.select_previous(),
            Some(KeyCode::Down | KeyCode::Tab) => state.select_next(),
            Some(KeyCode::Char(c)) => {
                if let Some(n) = c
                    .to_digit(10)
                    .and_then(|n| (n as usize).checked_sub(1))
                    .filter(|n| *n < count)
                {
                    state.select(Some(n));
                }
            }
            Some(KeyCode::Enter) => {
                let n = state.selected().unwrap_or(0);
                return Ok(Some(n.min(count.saturating_sub(1))));
            }
            _ => {}
        }
        if made.elapsed() >= refresh {
            match view(std::mem::take(&mut pressed)) {
                Some(now) => lines = now,
                None => return Ok(None),
            }
            made = Instant::now();
        }
    }
}

impl Ui for Tui {
    fn language(&mut self, l: Lang) {
        self.lang = l;
    }
    fn menu_while(
        &mut self,
        title: &str,
        view: &mut dyn FnMut(bool) -> Option<Vec<String>>,
        items: &[String],
    ) -> io::Result<Option<usize>> {
        let help = self
            .lang
            .t("Mũi tên: chọn   Enter: mở", "Arrows: choose   Enter: open");
        let mut draw = |tui: &mut Self, lines: &[String], state: &mut ListState| {
            tui.terminal.draw(|f| {
                let area = frame(f, title, help);
                let need = rows(lines, area.width).saturating_add(1);
                let list_rows = u16::try_from(items.len()).unwrap_or(u16::MAX);
                let [top, bottom] = Layout::vertical([
                    Constraint::Length(
                        need.min(area.height.saturating_sub(list_rows.min(area.height / 2))),
                    ),
                    Constraint::Min(1),
                ])
                .areas(area);
                f.render_widget(Paragraph::new(text(lines)).wrap(Wrap { trim: false }), top);
                let list = List::new(items.iter().map(String::as_str))
                    .highlight_symbol("> ")
                    .highlight_style(Style::new().add_modifier(Modifier::REVERSED));
                f.render_stateful_widget(list, bottom, state);
            })?;
            Ok(())
        };
        choose(
            self,
            &mut draw,
            &mut |tui, wait| Ok(tui.key(wait)?.map(|k| k.code)),
            view,
            items.len(),
            REFRESH,
        )
    }

    fn input(
        &mut self,
        title: &str,
        hint: &[String],
        start: &str,
        secret: bool,
    ) -> io::Result<Option<String>> {
        let help = self.lang.t(
            "Enter: nhận   Esc: quay lại   Ctrl+U: xóa dòng",
            "Enter: accept   Esc: back   Ctrl+U: clear",
        );
        // Room for all of it: a text that grows leaves copies behind.
        let mut value = Zeroizing::new(String::with_capacity(LONGEST + start.len() + 8));
        value.push_str(start);
        let mut idle = 0;
        loop {
            let mut shown = if secret {
                "*".repeat(value.chars().count())
            } else {
                value.to_string()
            };
            self.terminal.draw(|f| {
                let area = frame(f, title, help);
                let need = rows(hint, area.width)
                    .saturating_add(1)
                    .min(area.height.saturating_sub(3));
                let [top, field, _] = Layout::vertical([
                    Constraint::Length(need),
                    Constraint::Length(3),
                    Constraint::Min(0),
                ])
                .areas(area);
                f.render_widget(Paragraph::new(text(hint)).wrap(Wrap { trim: false }), top);
                // Keep the end of a long value visible.
                let room = usize::from(field.width.saturating_sub(4));
                let skip = shown.chars().count().saturating_sub(room);
                let part: String = shown.chars().skip(skip).collect();
                let x = field.x + 1 + u16::try_from(part.chars().count()).unwrap_or(0);
                f.render_widget(Paragraph::new(part).block(Block::bordered()), field);
                f.set_cursor_position((x, field.y + 1));
            })?;
            shown.zeroize();
            let Some(k) = self.key(REFRESH)? else {
                idle += 1;
                if secret && idle > IDLE {
                    value.zeroize();
                    return Ok(None);
                }
                continue;
            };
            idle = 0;
            match k.code {
                KeyCode::Enter => return Ok(Some(std::mem::take(&mut *value))),
                KeyCode::Esc => {
                    value.zeroize();
                    return Ok(None);
                }
                KeyCode::Backspace => drop(value.pop()),
                KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    value.zeroize()
                }
                KeyCode::Char(c)
                    if !k.modifiers.contains(KeyModifiers::CONTROL) && value.len() < LONGEST =>
                {
                    value.push(c)
                }
                _ => {}
            }
        }
    }

    fn message(&mut self, title: &str, lines: &[String]) -> io::Result<()> {
        let help = self.lang.t("Enter: tiếp tục", "Enter: go on");
        self.log.clear();
        loop {
            self.terminal.draw(|f| {
                let area = frame(f, title, help);
                f.render_widget(Paragraph::new(text(lines)).wrap(Wrap { trim: false }), area);
            })?;
            if self.key(REFRESH)?.is_some_and(|k| k.code == KeyCode::Enter) {
                return Ok(());
            }
        }
    }

    fn progress(&mut self, title: &str, line: &str) -> io::Result<()> {
        self.log.push(line.to_owned());
        let log = &self.log;
        self.terminal.draw(|f| {
            let area = frame(f, title, "");
            let first = log.len().saturating_sub(usize::from(area.height));
            f.render_widget(
                Paragraph::new(text(&log[first..])).wrap(Wrap { trim: false }),
                area,
            );
        })?;
        Ok(())
    }
    fn end_when_idle(&mut self, on: bool) {
        self.idle.set(on);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the menu says at each new picture. `keys`: what a person does while it waits; none at the end.
    fn told(keys: &[Option<KeyCode>]) -> Vec<bool> {
        let mut keys = keys.iter().copied();
        let mut told = vec![];
        let mut wait = |_: &mut (), left: Duration| {
            let key = keys.next().ok_or(io::ErrorKind::UnexpectedEof)?;
            if key.is_none() {
                std::thread::sleep(left);
            }
            Ok(key)
        };
        let mut view = |pressed| {
            told.push(pressed);
            Some(vec![])
        };
        let refresh = Duration::from_millis(20);
        choose(
            &mut (),
            &mut |_, _, _| Ok(()),
            &mut wait,
            &mut view,
            3,
            refresh,
        )
        .unwrap_err();
        told
    }

    #[test]
    fn the_menu_tells_a_key_from_its_own_refresh() {
        assert_eq!(told(&[None, None, None]), [false; 4]);
        // One key: it is told once, with the next picture, and the picture after that is the menu's own again.
        let down = Some(KeyCode::Down);
        assert_eq!(told(&[None, down, None, None]), [false, false, true, false]);
    }

    #[test]
    fn a_choice_is_the_line_that_is_marked() {
        for (keys, line) in [
            (vec![KeyCode::Enter], 0),
            (vec![KeyCode::Down, KeyCode::Enter], 1),
            (
                vec![KeyCode::Char('3'), KeyCode::Char('9'), KeyCode::Enter],
                2,
            ),
        ] {
            let mut keys = keys.into_iter();
            let mut key = |_: &mut (), _| Ok(keys.next());
            let chosen = choose(
                &mut (),
                &mut |_, _, _| Ok(()),
                &mut key,
                &mut |_| Some(vec![]),
                3,
                Duration::from_secs(60),
            );
            assert_eq!(chosen.unwrap(), Some(line));
        }
    }
}
