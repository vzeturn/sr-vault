//! The rows with the values of a secret while it is written.
use leptos::prelude::*;
use zeroize::Zeroize;

/// A row is made in a click or in an effect and lives as long as the list, so its signals belong to nobody:
/// a signal made inside an effect would be gone the next time that effect runs, and the page with it.
#[derive(Clone)]
pub struct Row {
    pub n: u32,
    pub name: ArcRwSignal<String>,
    pub value: ArcRwSignal<String>,
}

#[derive(Clone, Copy)]
pub struct Rows {
    pub list: RwSignal<Vec<Row>>,
    count: StoredValue<u32>,
}

impl Rows {
    pub fn new<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let rows = Rows {
            list: RwSignal::new(vec![]),
            count: StoredValue::new(0),
        };
        rows.replace(names);
        on_cleanup(move || rows.wipe());
        rows
    }

    fn row(self, name: &str) -> Row {
        let n = self.count.try_update_value(|c| {
            *c = c.wrapping_add(1);
            *c
        });
        Row {
            n: n.unwrap_or_default(),
            name: ArcRwSignal::new(name.to_owned()),
            value: ArcRwSignal::new(String::new()),
        }
    }

    pub fn add(self, name: &str) {
        let row = self.row(name);
        self.list.update(|l| l.push(row));
    }

    /// Other rows instead of these.
    pub fn replace<'a>(self, names: impl IntoIterator<Item = &'a str>) {
        let new = names.into_iter().map(|n| self.row(n)).collect();
        self.wipe();
        self.list.set(new);
    }

    pub fn remove(self, n: u32) {
        self.list.update(|l| {
            l.iter().filter(|r| r.n == n).for_each(wipe);
            l.retain(|r| r.n != n);
        });
    }

    /// Nothing has been typed as a value. Does not subscribe.
    pub fn untouched(self) -> bool {
        self.list
            .with_untracked(|l| l.iter().all(|r| r.value.with_untracked(String::is_empty)))
    }

    /// Every row has a name of its own and a value.
    pub fn complete(self) -> bool {
        self.list.with(|l| {
            let mut names: Vec<String> = l
                .iter()
                .map(|r| r.name.with(|n| n.trim().to_owned()))
                .collect();
            names.sort();
            names.dedup();
            // Every value is read, so that a change of any of them is noticed.
            let filled = l.iter().filter(|r| !r.value.with(String::is_empty)).count();
            !l.is_empty()
                && names.len() == l.len()
                && filled == l.len()
                && names.iter().all(|n| !n.is_empty())
        })
    }

    fn wipe(self) {
        self.list.try_with_untracked(|l| l.iter().for_each(wipe));
    }
}

fn wipe(r: &Row) {
    r.value.try_update(|v| v.zeroize());
}
