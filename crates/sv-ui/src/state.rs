//! State of the whole app: language, look, route, session, messages.
use crate::api::{self, Fail};
use crate::entra::Entry;
use crate::guide;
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

/// What the page asked for that ends the running server.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Away {
    StartAgain,
    Restore,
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
    /// Id of the last person who was signed in on this page; None after it was loaded anew.
    person: RwSignal<Option<String>>,
    /// Changes only when the roles do. Each refresh of the session brings a new `me`, and a page that
    /// depends on that would be built again and lose what was typed.
    pub roles: Memo<Vec<SystemRole>>,
    /// True once GET /auth/me has been answered.
    pub asked_me: RwSignal<bool>,
    /// Set during first setup, so the shares stay on the page after the server is ready.
    pub in_setup: RwSignal<bool>,
    /// The recovery shares were made but not yet entered back.
    pub confirming: RwSignal<bool>,
    /// Pages before sign-in on the screen; they show the messages themselves.
    pub frames: RwSignal<u32>,
    /// The guide waits for the server to start again: not reaching it is expected.
    pub restarting: RwSignal<bool>,
    /// This page asked for something that makes the server start again, and waits for the new one.
    pub away: RwSignal<Option<Away>>,
    /// The server refused a right code because its clock is off.
    pub clock_differs: RwSignal<bool>,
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
            person: RwSignal::new(None),
            roles: Memo::new(move |_| {
                me.with(|m| m.as_ref().map(|m| m.roles.clone()).unwrap_or_default())
            }),
            asked_me: RwSignal::new(false),
            in_setup: RwSignal::new(false),
            confirming: RwSignal::new(false),
            frames: RwSignal::new(0),
            restarting: RwSignal::new(false),
            away: RwSignal::new(None),
            clock_differs: RwSignal::new(false),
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
        if self.unreachable.get() && !self.restarting.get() {
            return Phase::Unreachable;
        }
        let Some((initialised, sealed, recovering, setting_up)) = self.status.with(|s| {
            s.as_ref()
                .map(|s| (s.initialised, s.sealed, s.recovery.is_some(), s.setup_open))
        }) else {
            return Phase::Starting;
        };
        // While it is set up the guide has every step, the unsealing after its restart included.
        if !initialised || self.in_setup.get() || (setting_up && !recovering) {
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

    /// The server is about to end because this page asked: nothing of this session holds any more.
    pub fn server_leaves(self, why: Away) {
        self.me.set(None);
        self.confirming.set(false);
        self.in_setup.set(false);
        guide::forget();
        self.away.set(Some(why));
    }

    /// The new server answers. What the old one said about its vault is forgotten.
    pub fn server_back(self) {
        let Some(why) = self.away.get_untracked() else {
            return;
        };
        self.status.set(None);
        self.unreachable.set(false);
        self.away.set(None);
        if why == Away::Restore {
            self.say(true, k!(bak.returned));
        }
        browser::go("#/");
        self.load_status();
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
    pub fn is_owner(self) -> bool {
        self.has_role(&[SystemRole::Owner])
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
        } else if fail.is("restarting") {
            // Another vault takes the place of this one.
            guide::forget();
            self.load_status();
        } else if fail.is("sealed") || fail.is("recovery") {
            self.load_status();
        } else if fail.is("clock_differs") {
            self.clock_differs.set(true);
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
        // A sign-in: nobody was here just before. The address may still be the page somebody else left.
        if self.me.with_untracked(Option::is_none) {
            let same = self
                .person
                .with_untracked(|p| p.as_ref().is_none_or(|p| *p == me.id));
            if !self.route.with_untracked(|r| r.kept_for(&me.roles, same)) {
                self.route.set(Route::Dashboard);
                browser::go(&Route::Dashboard.href());
            }
        }
        self.person.set(Some(me.id.clone()));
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

    /// Every answer with the status goes through here. What the first steps hold is wiped as soon as they are over,
    /// wherever they ended.
    pub fn learned(self, now: Status) {
        if self
            .status
            .with_untracked(|before| guide::over(before.as_ref(), &now))
        {
            guide::forget();
        }
        self.status.set(Some(now));
    }

    pub fn load_status(self) {
        spawn_local(async move {
            match api::get::<Status>("/status").await {
                Ok(s) => {
                    self.offset.set(s.time.saturating_sub(pc_now()));
                    self.unreachable.set(false);
                    // Nothing answers a session while the vault waits for its recovery.
                    let open = s.initialised && !s.sealed && s.recovery.is_none();
                    let session = s.session;
                    if !open {
                        self.me.set(None);
                    }
                    self.learned(s);
                    if open && self.me.with_untracked(Option::is_none) {
                        if session {
                            self.load_me().await;
                        } else {
                            self.asked_me.set(true);
                        }
                    }
                }
                Err(_) => self.unreachable.set(true),
            }
        });
    }

    /// Only the clock of the server is read again. Nothing else of the page changes.
    pub fn read_clock(self) {
        spawn_local(async move {
            if let Ok(s) = api::get::<Status>("/status").await {
                self.offset.set(s.time.saturating_sub(pc_now()));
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

    /// The start of a countdown. The clock of the page is read twice a second: without this its last reading
    /// can lie before the start, and the countdown takes that for a clock that went back, that is, for its end.
    pub fn moment(self) -> i64 {
        let now = pc_now();
        self.pc.set(now);
        now
    }

    pub fn copy(self, text: &str) {
        self.copy_then(text, || {});
    }

    /// Like `copy`; `done` runs only when the text is in the clipboard.
    pub fn copy_then(self, text: &str, done: impl FnOnce() + 'static) {
        let write = browser::clipboard_write(text);
        spawn_local(async move {
            if write.await {
                self.clip_since.set(Some(self.moment()));
                self.say(true, k!(copied));
                done();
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
