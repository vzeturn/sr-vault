//! Sign-in of the made-up API, with Microsoft and its signing keys.
use super::answer::{MISSING, NONE, Out, at, body, ok, page};
use super::data::{DAY, HOUR, MINUTE, Store, hash, list};
use crate::api::Verb::{self, Get, Post, Put};
use sv_types::*;

pub const TENANT: &str = "11111111-2222-4333-8444-555555555555";
pub const CLIENT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

/// 000000 is always wrong. 111111 stands for an account with many wrong codes: it needs a second one.
fn two_codes(code: &str, next: Option<&str>, status: u16) -> Result<(), (u16, &'static str)> {
    match (code, next) {
        ("000000", _) | (_, Some("000000")) => Err((status, "bad_code")),
        ("111111", None) => Err((status, "two_codes_needed")),
        _ => Ok(()),
    }
}

pub fn keys(now: i64) -> Vec<MicrosoftKeyInfo> {
    let key = |kid: &str, state, by: &[&str], days: i64, seen: i64, n| MicrosoftKeyInfo {
        kid: kid.into(),
        needs_owner: state == MicrosoftKeyState::Reported && by.len() >= 2,
        fingerprint: hash(n),
        state,
        reported_by: list(by),
        first_seen: now - days * DAY,
        last_seen: now - seen * DAY,
        accepted_at: (state != MicrosoftKeyState::Reported).then_some(now - days * DAY),
        accepted_by: if state == MicrosoftKeyState::Reported {
            vec![]
        } else {
            list(by)
        },
    };
    let both = ["Nguyễn Văn An", "Trần Thị Bình"];
    vec![
        key(
            "made-up-key-3",
            MicrosoftKeyState::Reported,
            &both[..1],
            0,
            0,
            903,
        ),
        key(
            "made-up-key-2",
            MicrosoftKeyState::Accepted,
            &both,
            40,
            0,
            902,
        ),
        key(
            "made-up-key-1",
            MicrosoftKeyState::Leaving,
            &both,
            95,
            6,
            901,
        ),
    ]
}

pub fn links(now: i64) -> Vec<MicrosoftLinkInfo> {
    vec![MicrosoftLinkInfo {
        microsoft: "i-91".into(),
        microsoft_name: Some("le.hoang.minh@corp.example".into()),
        microsoft_display: "Lê Hoàng Minh".into(),
        account: "i-92".into(),
        account_login: "minhlh".into(),
        account_mail: Some("minhlh@corp.example".into()),
        account_display: "Lê Hoàng Minh".into(),
        requested_at: now - 3 * HOUR,
        ends_at: now + 6 * DAY,
    }]
}

fn redeem(verifier: String) -> MicrosoftRedeem {
    MicrosoftRedeem {
        token_url: format!("https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"),
        client_id: CLIENT.into(),
        redirect_uri: "https://vault.corp.example/signin/microsoft".into(),
        code_verifier: verifier,
    }
}

impl Store {
    /// What /settings/microsoft answers. "msoff" is not switched on yet, "mstested" has passed the test as well, and in
    /// "msnoway" the test has passed but no local account can sign in.
    pub fn microsoft_settings(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        let stored = self.settings.get("microsoft").cloned().unwrap_or_default();
        let mut x: MicrosoftSettings = serde_json::from_value(stored).map_err(|_| MISSING)?;
        let tested = matches!(self.scene.as_str(), "mstested" | "msnoway");
        let way_back = self.scene != "msnoway";
        match (verb, parts) {
            (Get, []) => {}
            (Put, []) => {
                self.stepped_up(now)?;
                let new: MicrosoftSettings = body(json)?;
                let same = (&new.tenant_id, &new.client_id) == (&x.tenant_id, &x.client_id);
                let may = way_back && ((tested && same) || (x.enabled && same));
                if new.fetch_keys || new.label.chars().count() > 60 {
                    return Err((400, "invalid"));
                }
                if new.enabled && !may {
                    return Err((409, "conflict"));
                }
                x = MicrosoftSettings {
                    redirect_uri: x.redirect_uri,
                    ..new
                };
                self.settings
                    .insert("microsoft".into(), serde_json::json!(x));
            }
            (Post, ["test", "start"]) => {
                self.stepped_up(now)?;
                return ok(&MicrosoftStart {
                    url: format!(
                        "https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize?client_id={CLIENT}&state=made-up-state"
                    ),
                });
            }
            (Post, ["test", "redeem"]) => {
                body::<MicrosoftRedeemRequest>(json)?;
                return ok(&redeem(self.made_up(43)));
            }
            (Post, ["test", "finish"]) => {
                let r: MicrosoftFinish = body(json)?;
                let good = r.error.is_none() && self.scene != "msfail";
                return ok(&MicrosoftTestResult {
                    ok: good,
                    message: "made up".into(),
                    code: (!good).then(|| "oidc_not_assigned".into()),
                    account: good.then(|| "minh.anh@corp.example".into()),
                });
            }
            _ => return Err(MISSING),
        }
        ok(&MicrosoftStatus {
            settings: x,
            test_valid_until: tested.then_some(now + 20 * HOUR),
            next_redirect_uri: None,
            way_back,
        })
    }

    fn microsoft(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        let done = |me: Option<Me>, ticket: Option<String>| MicrosoftSignIn {
            me,
            link_ticket: ticket,
            return_to: "/secrets".into(),
            microsoft_name: Some("minh.anh@corp.example".into()),
            factor: None,
        };
        match (verb, parts) {
            (Post, ["redeem"]) => {
                body::<MicrosoftRedeemRequest>(json)?;
                ok(&redeem(self.made_up(43)))
            }
            (Post, ["finish"]) => {
                if body::<MicrosoftFinish>(json)?.error.is_some() {
                    return Err((401, "oidc_declined"));
                }
                match self.scene.as_str() {
                    "mskey" => Err((401, "oidc_key_unknown")),
                    "mslink" => {
                        let ticket = self.made_up(24);
                        ok(&done(None, Some(ticket)))
                    }
                    _ => {
                        self.sign_in(now, false);
                        ok(&done(self.me.clone(), None))
                    }
                }
            }
            (Post, ["link"]) => {
                let r: MicrosoftLinkRequest = body(json)?;
                if r.password.len() < 4 {
                    return Err((401, "sign_in_refused"));
                }
                let same = r.username == "minh.anh";
                self.linking = Some(same);
                ok(&MicrosoftLinkFactor {
                    ticket: self.made_up(24),
                    enrolled: r.username != "moi" && !self.setup_without_factor(),
                    microsoft: "minh.anh@corp.example".into(),
                    directory: r.username.clone(),
                    needs_administrator: !same,
                })
            }
            (_, ["links"]) if self.me.is_none() => Err((401, "unauthenticated")),
            (Get, ["links"]) => page(&self.links),
            (Post, ["links"]) => {
                self.stepped_up(now)?;
                let r: MicrosoftLinkDecision = body(json)?;
                if r.accept {
                    let code = r.code.as_deref().ok_or((400, "invalid"))?;
                    two_codes(code, r.next_code.as_deref(), 400)?;
                }
                let i = at(&mut self.links, &r.microsoft, |l| &l.microsoft)?;
                self.links.remove(i);
                page(&self.links)
            }
            (_, ["keys", ..]) if self.me.is_none() => Err((401, "unauthenticated")),
            (Get, ["keys"]) => page(&self.keys),
            (Post, ["keys"]) => {
                body::<MicrosoftKeyReport>(json)?;
                NONE
            }
            (Post, ["keys", kid]) => {
                self.stepped_up(now)?;
                let r: MicrosoftKeyDecision = body(json)?;
                let i = at(&mut self.keys, kid, |k| &k.kid)?;
                if self.keys[i].fingerprint != r.fingerprint {
                    return Err((409, "conflict"));
                }
                two_codes(&r.code, r.next_code.as_deref(), 400)?;
                self.keys[i].state = if r.accept {
                    MicrosoftKeyState::Accepted
                } else {
                    MicrosoftKeyState::Removed
                };
                NONE
            }
            _ => Err(MISSING),
        }
    }

    pub(super) fn sign_in_rules(&mut self, verb: Verb, json: &str) -> Out {
        if verb == Put {
            let rules: SignInRules = body(json)?;
            let stored = serde_json::to_value(rules).map_err(|_| MISSING)?;
            self.settings.insert("sign-in".into(), stored);
        }
        let rules = self.settings.get("sign-in").cloned();
        ok(&SignInRulesState {
            rules: rules
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default(),
            missing: match self.scene.as_str() {
                "msoff" => vec!["no_provider".into(), "no_administrator".into()],
                _ => vec![],
            },
        })
    }

    pub fn auth(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        match (verb, parts) {
            (Post, ["saml", "factor"]) => ok(&NextFactor {
                ticket: self.made_up(24),
                enrolled: true,
            }),
            (Get, ["methods"]) => ok(&AuthMethods {
                saml: !matches!(self.scene.as_str(), "auto" | "onlysso" | "onlylocal"),
                ldap: !matches!(self.scene.as_str(), "onlysso" | "onlylocal"),
                local: self.scene != "onlysso",
                sso_label: "Microsoft".into(),
                microsoft: matches!(self.scene.as_str(), "auto" | "onlysso"),
                auto_sign_in: matches!(self.scene.as_str(), "auto" | "onlysso" | "autosaml"),
                off_after_recovery: vec![],
                only_provider: self.scene == "onlyprovider",
            }),
            (Get, ["me"]) => {
                let me = self.me.as_mut().ok_or((401, "unauthenticated"))?;
                me.expires_at = now + 10 * MINUTE;
                ok(me)
            }
            (Post, ["ldap" | "local"]) => {
                let r: PasswordSignIn = body(json)?;
                if r.password.len() < 4 {
                    return Err((401, "bad_credentials"));
                }
                // This name stands for a second person, who may see less.
                let who = if r.username == "vanhanh" {
                    "vanhanh-"
                } else {
                    ""
                };
                ok(&NextFactor {
                    ticket: format!("{who}{}", self.made_up(24)),
                    enrolled: r.username != "moi" && !self.setup_without_factor(),
                })
            }
            (Post, ["totp", "enrol"]) => {
                let secret: String = (0..32)
                    .map(|_| {
                        char::from(
                            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
                                [(self.number() >> 20) as usize % 32],
                        )
                    })
                    .collect();
                let otpauth_uri = format!(
                    "otpauth://totp/SR%20Vault:moi?secret={secret}&issuer=SR%20Vault&algorithm=SHA1&digits=6&period=30"
                );
                ok(&TotpEnrolment {
                    ticket: self.made_up(24),
                    secret_base32: secret,
                    otpauth_uri,
                })
            }
            (Post, ["totp"]) => {
                let r: TotpAnswer = body(json)?;
                two_codes(&r.code, r.next_code.as_deref(), 401)?;
                self.sign_in(now, false);
                if r.ticket.starts_with("vanhanh-")
                    && let Some(me) = self.me.as_mut()
                {
                    me.id = "u-2".into();
                    me.roles = vec![SystemRole::Operator];
                }
                self.setup_signed_in();
                let mut me = self.me.clone().ok_or(MISSING)?;
                me.wrong_codes = if r.next_code.is_some() { 3 } else { 0 };
                let link = self.linking.take().map(|made| MicrosoftLink {
                    made,
                    waits_until: (!made).then_some(now + 7 * DAY),
                });
                ok(&SignedIn { me, link })
            }
            (Post, ["step-up"]) => {
                let r: StepUpRequest = body(json)?;
                two_codes(&r.code, r.next_code.as_deref(), 400)?;
                let me = self.me.as_mut().ok_or((401, "unauthenticated"))?;
                me.step_up_until = Some(now + 5 * MINUTE);
                ok(me)
            }
            (_, ["microsoft", rest @ ..]) => self.microsoft(verb, rest, json, now),
            (Post, ["saml", "step-up"]) => {
                body::<SamlStepUpRequest>(json)?;
                ok(&serde_json::json!({"url": "https://idp.example.test/again"}))
            }
            (Post, ["logout"]) => {
                self.me = None;
                NONE
            }
            // "nobody" stands for a name that has never tried to sign in.
            (Post, ["enrol-codes"]) if json.contains("\"nobody\"") => Err((400, "invalid")),
            (Post, ["enrol-codes"]) => ok(&EnrolCode {
                code: self.made_up(12),
                expires_at: now + 24 * HOUR,
            }),
            _ => Err(MISSING),
        }
    }
}
