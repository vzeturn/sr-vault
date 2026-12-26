//! Sign-in of the made-up API, with Microsoft and its signing keys.
use super::answer::{MISSING, NONE, Out, at, body, ok, page};
use super::data::{DAY, HOUR, MINUTE, Store, hash, list};
use crate::api::Verb::{self, Get, Post};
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

impl Store {
    fn microsoft(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        let done = |me: Option<Me>, ticket: Option<String>| MicrosoftSignIn {
            me,
            link_ticket: ticket,
            return_to: "/secrets".into(),
        };
        match (verb, parts) {
            (Post, ["redeem"]) => {
                body::<MicrosoftRedeemRequest>(json)?;
                ok(&MicrosoftRedeem {
                    token_url: format!(
                        "https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
                    ),
                    client_id: CLIENT.into(),
                    redirect_uri: "https://vault.corp.example/signin/microsoft".into(),
                    code_verifier: self.made_up(43),
                })
            }
            (Post, ["finish"]) => {
                body::<MicrosoftFinish>(json)?;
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
                if body::<MicrosoftLinkRequest>(json)?.password.len() < 4 {
                    return Err((401, "bad_credentials"));
                }
                self.sign_in(now, false);
                ok(&done(self.me.clone(), None))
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
                if r.accept {
                    self.keys[i].state = MicrosoftKeyState::Accepted;
                } else {
                    self.keys.remove(i);
                }
                NONE
            }
            _ => Err(MISSING),
        }
    }

    pub fn auth(&mut self, verb: Verb, parts: &[&str], json: &str, now: i64) -> Out {
        match (verb, parts) {
            (Get, ["methods"]) => ok(&AuthMethods {
                saml: !matches!(self.scene.as_str(), "auto" | "onlysso"),
                ldap: self.scene != "onlysso",
                local: true,
                sso_label: "Microsoft".into(),
                microsoft: matches!(self.scene.as_str(), "auto" | "onlysso"),
                auto_sign_in: matches!(self.scene.as_str(), "auto" | "onlysso" | "autosaml"),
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
                ok(&NextFactor {
                    ticket: self.made_up(24),
                    enrolled: r.username != "moi",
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
                let mut answer = self.me.clone().ok_or(MISSING)?;
                answer.wrong_codes = if r.next_code.is_some() { 3 } else { 0 };
                ok(&answer)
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
            (Post, ["enrol-codes"]) => ok(&EnrolCode {
                code: self.made_up(12),
                expires_at: now + 24 * HOUR,
            }),
            _ => Err(MISSING),
        }
    }
}
