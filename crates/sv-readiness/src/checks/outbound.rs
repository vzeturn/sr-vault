//! The outbound rule of the firewall, opened for one check and closed again whatever happens.
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

/// Exactly one address, one port and one protocol.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OutboundRule {
    /// Two rules can be for the same address, also a lasting one of the settings. Close only the
    /// rule with this id.
    pub id: Uuid,
    pub to: SocketAddr,
    pub protocol: Protocol,
    /// The firewall must forget the rule by itself after this time, for the case that the vault is
    /// killed (nftables: element with a timeout).
    pub lasts: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the outbound rule could not be changed")]
pub struct OutboundError;

/// Implemented by the server, which asks the root helper.
#[async_trait]
pub trait Outbound: Send + Sync + 'static {
    async fn open(&self, rule: &OutboundRule) -> Result<(), OutboundError>;
    /// Also called when `open` failed or gave no answer in time, and possibly more than once. A rule
    /// that is not there is no error.
    async fn close(&self, rule: &OutboundRule) -> Result<(), OutboundError>;
}

const ANSWER: Duration = Duration::from_secs(5);
const TRIES: u32 = 4;

/// Runs in a task of its own that nobody aborts, so that the end is always reached. False: a rule
/// could not be closed.
pub(crate) async fn close_all(outbound: &Arc<dyn Outbound>, rules: &[OutboundRule]) -> bool {
    let mut closed = true;
    for rule in rules {
        let mut done = false;
        for n in 0..TRIES {
            if n > 0 {
                tokio::time::sleep(Duration::from_millis(250 * u64::from(n))).await;
            }
            if call(outbound, rule, false).await {
                done = true;
                break;
            }
        }
        if !done {
            tracing::error!(to = %rule.to, "an outbound rule could not be closed; it ends by itself");
            closed = false;
        }
    }
    closed
}

pub(crate) async fn open(outbound: &Arc<dyn Outbound>, rule: &OutboundRule) -> bool {
    call(outbound, rule, true).await
}

/// In a task, so that a panic in the implementation does not skip the closing.
async fn call(outbound: &Arc<dyn Outbound>, rule: &OutboundRule, open: bool) -> bool {
    let (o, r) = (outbound.clone(), rule.clone());
    let mut task = tokio::spawn(async move {
        if open {
            o.open(&r).await
        } else {
            o.close(&r).await
        }
    });
    match tokio::time::timeout(ANSWER, &mut task).await {
        Ok(result) => matches!(result, Ok(Ok(()))),
        Err(_) => {
            // An answer that comes late may have opened the rule after all.
            let (o, r) = (outbound.clone(), rule.clone());
            tokio::spawn(async move {
                if matches!(task.await, Ok(Ok(()))) && open && o.close(&r).await.is_err() {
                    tracing::error!(to = %r.to, "a late outbound rule could not be closed");
                }
            });
            false
        }
    }
}
