//! The network of the machine, changed by the owner over the web.
use super::{Vault, call, raw, session, text};
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use sv_appliance::secret::SecretText;

const PATH: &str = "settings/network";

impl Vault {
    /// Asks for another address as the page does. Gives the token that keeps the change.
    pub fn move_to(&self, h: &Host, address: &str) -> Res<SecretText> {
        let (_, csrf) = session(h, self.password.expose(), self.factor.expose(), &self.step)?;
        let mut new = call(h, PATH, None)?["current"].clone();
        new["address"] = json!(address);
        let (status, answer) = raw(h, "PUT", PATH, Some(&new), &csrf)?;
        if status != "200" {
            return Err(format!("the change of the network over the web: status {status}").into());
        }
        let answer: Value = serde_json::from_str(&answer)?;
        Ok(SecretText::new(text(&answer, "confirm_token")?.to_owned()))
    }

    /// Confirms on the port of the new address, without a session.
    pub fn keep_network(&self, h: &Host, port: u16, token: &SecretText) -> Res<bool> {
        let body = json!({ "token": token.expose() }).to_string();
        let url = format!("https://127.0.0.1:{port}/api/v1/{PATH}/confirm");
        let status = h.c.output(&[
            "curl",
            "-ks",
            "-m",
            "20",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
            &url,
        ])?;
        Ok(matches!(status.trim(), "200" | "204"))
    }
}
