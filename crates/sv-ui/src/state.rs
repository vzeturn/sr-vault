//! State of the whole app: language, look, route, session, messages.
use crate::api::{self, Fail};
use crate::entra::Entry;
use crate::i18n::{L, Lang};
use crate::logic::{SHOW_MS, SessionStep, session_step};
use crate::route::Route;
use crate::util::pc_now;
use crate::{browser, k};
use leptos::prelude::*;
use leptos::task::spawn_local;
use std::sync::OnceLock;
use sv_types::{Brand, Capability, Me, ReadinessDraft, SecretMeta, Status, SystemRole};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Look {
    System,
    Light,
    Dark,
}

/// What the whole window shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Starting,
    Unreachable,
    Setup,
    Sealed,
    /// The server waits for a recovery on its console.
    Recovery,
    SignIn,
    Open,
}

#[derive(Clone)]
pub struct Toast {
    pub id: u64,
    pub good: bool,
    pub text: L,
}

#[derive(Clone, Copy)]
pub struct App {
    pub lang: RwSignal<Lang>,
    pub look: RwSignal<Look>,
    pub route: RwSignal<Route>,
    pub status: RwSignal<Option<Status>>,
    pub unreachable: RwSignal<bool>,
    pub me: RwSignal<Option<Me>>,
    /// Changes only when the roles do. Each refresh of the session brings a new `me`, and a page that
    /// depends on that would be built again and lose what was typed.
    pub roles: Memo<Vec<SystemRole>>,
    /// True once GET /auth/me has been answered.
    pub asked_me: RwSignal<bool>,
    /// Set during first setup, so the shares stay on the page after the server is ready.
    pub in_setup: RwSignal<bool>,
    /// The recovery shares were made but not yet entered back.
    pub confirming: RwSignal<bool>,
    pub brand: RwSignal<Brand>,
    pub toasts: RwSignal<Vec<Toast>>,
    /// The call to repeat after a fresh second factor.
    pub step_up: RwSignal<Option<Callback<()>>>,
    pub palette: RwSignal<bool>,
    /// Clock of this PC, twice a second.
    pub pc: RwSignal<i64>,
    /// Server clock minus the clock of this PC.
    pub offset: RwSignal<i64>,
    /// Last key or pointer use, and the last time the session was refreshed. PC clock.
    pub used: RwSignal<i64>,
    pub refreshed: RwSignal<i64>,
    pub clip_since: RwSignal<Option<i64>>,
    /// Why the sign-in page is shown again.
    pub ended: RwSignal<Option<L>>,
    /// How the browser came to this page.
    pub entry: RwSignal<Entry>,
    /// Wrong codes since the sign-in before this one, until the person has seen the number.
    pub wrong_codes: RwSignal<u32>,
    /// Settings that a recommendation filled in. Not saved yet.
    pub draft: RwSignal<Option<ReadinessDraft>>,
}

static APP: OnceLock<App> = OnceLock::new();

pub fn app() -> App {
    *APP.get_or_init(App::new)
}

impl App {
    fn new() -> Self {
        let now = pc_now();
        let me = RwSignal::new(None::<Me>);
        App {
            lang: RwSignal::new(Lang::Vi),
            look: RwSignal::new(Look::System),
            route: RwSignal::new(Route::Dashboard),
            status: RwSignal::new(None),
            unreachable: RwSignal::new(false),
            me,
            roles: Memo::new(move |_| {
                me.with(|m| m.as_ref().map(|m| m.roles.clone()).unwrap_or_default())
            }),
            asked_me: RwSignal::new(false),
            in_setup: RwSignal::new(false),
            confirming: RwSignal::new(false),
            brand: RwSignal::new(Brand::default()),
            toasts: RwSignal::new(vec![]),
            step_up: RwSignal::new(None),
            palette: RwSignal::new(false),
            pc: RwSignal::new(now),
            offset: RwSignal::new(0),
            used: RwSignal::new(now),
            refreshed: RwSignal::new(now),
            clip_since: RwSignal::new(None),
            ended: RwSignal::new(None),
            entry: RwSignal::new(Entry::Usual),
            wrong_codes: RwSignal::new(0),
            draft: RwSignal::new(None),
        }
    }

    pub fn phase(self) -> Phase {
        if self.unreachable.get() {
            return Phase::Unreachable;
        }
        let Some((initialised, sealed, recovering)) = self.status.with(|s| {
            s.as_ref()
                .map(|s| (s.initialised, s.sealed, s.recovery.is_some()))
        }) else {
            return Phase::Starting;
        };
        if !initialised || self.in_setup.get() {
            Phase::Setup
        } else if sealed {
            Phase::Sealed
        } else if recovering {
            Phase::Recovery
        } else if self.confirming.get() {
            Phase::Setup
        } else if self.me.with(Option::is_some) {
            Phase::Open
        } else if self.asked_me.get() {
            Phase::SignIn
        } else {
            Phase::Starting
        }
    }

    /// Time of the server, reactive.
    pub fn now(self) -> i64 {
        self.pc.get() + self.offset.get()
    }

    pub fn csrf(self) -> Option<String> {
        self.me
            .with_untracked(|m| m.as_ref().map(|m| m.csrf.clone()))
    }

    pub fn has_role(self, roles: &[SystemRole]) -> bool {
        self.roles
            .with(|mine| mine.iter().any(|r| roles.contains(r)))
    }
    /// The same question outside of a view.
    pub fn is_admin_now(self) -> bool {
        self.me.with_untracked(|m| {
            m.as_ref().is_some_and(|m| {
                m.roles
                    .iter()
                    .any(|r| matches!(r, SystemRole::Owner | SystemRole::Admin))
            })
        })
    }
    /// Owner or admin: may change settings. The server decides; this only hides what would be refused.
    pub fn is_admin(self) -> bool {
        self.has_role(&[SystemRole::Owner, SystemRole::Admin])
    }

    pub fn say(self, good: bool, text: L) {
        let id = self
            .toasts
            .with_untracked(|t| t.last().map_or(1, |t| t.id + 1));
        self.toasts.update(|t| t.push(Toast { id, good, text }));
        set_timeout(
            move || self.toasts.update(|t| t.retain(|x| x.id != id)),
            std::time::Duration::from_secs(if good { 5 } else { 9 }),
        );
    }

    /// Any failed call: an ended session or a sealed vault changes the whole window.
    pub fn saw_failure(self, fail: &Fail) {
        if fail.is("shares_unconfirmed") {
            self.confirming.set(true);
        } else if fail.is("sealed") || fail.is("recovery") || fail.is("restarting") {
            self.load_status();
        } else if fail.is("unauthenticated") && self.me.with_untracked(Option::is_some) {
            self.drop_session(k!(signed_out_ended));
        }
    }

    pub fn set_me(self, me: Me) {
        let now = pc_now();
        self.used.set(now);
        self.refreshed.set(now);
        self.ended.set(None);
        if me.wrong_codes > 0 {
            self.wrong_codes.set(me.wrong_codes);
        }
        crate::signin::allow_auto();
        self.me.set(Some(me));
    }

    /// Forgets the session on this page.
    pub fn drop_session(self, why: L) {
        self.step_up.set(None);
        self.palette.set(false);
        self.ended.set(Some(why));
        self.wrong_codes.set(0);
        self.draft.set(None);
        crate::signin::hold_auto();
        self.me.set(None);
        self.clear_clipboard();
    }

    pub fn sign_out(self, why: L) {
        spawn_local(async move {
            // The page forgets the session in any case; the server ends it by itself if the call is lost.
            let answer: Result<(), Fail> = api::post("/auth/logout", &()).await;
            if answer.is_err_and(|e| e.is("offline")) {
                self.say(false, k!(sign_out_offline));
            }
            self.drop_session(why);
        });
    }

    pub fn load_status(self) {
        spawn_local(async move {
            match api::get::<Status>("/status").await {
                Ok(s) => {
                    self.offset.set(s.time - pc_now());
                    self.unreachable.set(false);
                    // Nothing answers a session while the vault waits for its recovery.
                    let open = s.initialised && !s.sealed && s.recovery.is_none();
                    if !open {
                        self.me.set(None);
                    }
                    self.status.set(Some(s));
                    if open && self.me.with_untracked(Option::is_none) {
                        self.load_me().await;
                    }
                }
                Err(_) => self.unreachable.set(true),
            }
        });
    }

    /// The neutral look stays when there is no brand pack or no answer.
    pub fn load_brand(self) {
        spawn_local(async move {
            if let Ok(b) = api::get::<Brand>("/brand").await {
                self.brand.set(b);
            }
        });
    }

    async fn load_me(self) {
        if let Ok(me) = api::get::<Me>("/auth/me").await {
            self.set_me(me);
        }
        self.asked_me.set(true);
    }

    /// Asks the server for the new end of the session. This also counts as use on the server.
    pub fn refresh_me(self) {
        self.refreshed.set(pc_now());
        spawn_local(async move {
            if let Ok(me) = api::get::<Me>("/auth/me").await {
                self.set_me(me);
            }
        });
    }

    /// Twice a second.
    pub fn tick(self) {
        let now = pc_now();
        self.pc.set(now);
        if self
            .clip_since
            .get_untracked()
            .is_some_and(|s| crate::logic::left(s, now, SHOW_MS) == 0)
        {
            self.clear_clipboard();
        }
        let Some(end) = self.me.with_untracked(|m| m.as_ref().map(|m| m.expires_at)) else {
            return;
        };
        let (used, refreshed) = (self.used.get_untracked(), self.refreshed.get_untracked());
        match session_step(end, now + self.offset.get_untracked()) {
            SessionStep::End => self.sign_out(k!(signed_out_idle)),
            // Someone is working: move the end without asking, at most once a minute.
            _ if used > refreshed && now - refreshed > 60_000 => self.refresh_me(),
            _ => {}
        }
    }

    pub fn copy(self, text: &str) {
        let write = browser::clipboard_write(text);
        spawn_local(async move {
            if write.await {
                self.clip_since.set(Some(pc_now()));
                self.say(true, k!(copied));
            } else {
                self.say(false, k!(copy_failed));
            }
        });
    }

    /// Copies text that is not secret; the clipboard is left as it is afterwards.
    pub fn copy_plain(self, text: &str) {
        let write = browser::clipboard_write(text);
        spawn_local(async move {
            if write.await {
                self.say(true, k!(copied_plain))
            } else {
                self.say(false, k!(copy_failed))
            }
        });
    }

    fn clear_clipboard(self) {
        if self.clip_since.get_untracked().is_none() {
            return;
        }
        self.clip_since.set(None);
        let write = browser::clipboard_write("");
        spawn_local(async move {
            if write.await {
                self.say(true, k!(clip_cleared));
            } else {
                self.say(false, k!(clip_not_cleared));
            }
        });
    }
}

pub fn may(meta: &SecretMeta, cap: Capability) -> bool {
    meta.allowed.contains(&cap)
}
