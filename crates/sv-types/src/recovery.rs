//! After a recovery of the vault: what is switched off until an owner confirms it, and the step on the console that
//! accepts the recovery. Nothing here holds a value of a secret, a password hash, a seed or a token.
use crate::*;

tags!(
    /// What a switched-off row is.
    OffKind {
        Grant,
        Secret,
        Account,
        SecondFactor,
        PersonLink,
        Machine,
        /// A role id or a client certificate that leads to a machine. Useless without the machine and the other way round.
        MachineIndex,
        /// An access key of a machine.
        MachineKey,
        /// The accepted signing keys of Microsoft.
        MicrosoftKeys,
        Setting,
        Brand,
        Other,
    }
);
tags!(
    /// What the audit chain holds about the row. It helps to decide and proves nothing.
    OffChain {
        /// Nothing against the row.
        Nothing,
        /// The last record has another content: the row may be an older one or changed by hand.
        Changed,
        /// The last record says that the row was removed.
        Removed,
    }
);
dto!(
    pub struct OffItem {
        /// For confirm and remove. Of no other use.
        id: Id,
        kind: OffKind,
        /// For people. Empty when the row is damaged.
        name: String,
        chain: OffChain,
        /// Only for `OffKind::Grant`.
        grant: Option<Grant>,
        /// What helps to recognise a wrong row, for example the address of the directory.
        details: BTreeMap<String, String>,
        /// Damaged or gone: nobody can read what it said, so it can only be removed. Never read it as "was not set".
        lost: bool,
    }
);
dto!(
    /// Answer of GET /recovery/unproven.
    pub struct OffList {
        items: Vec<OffItem>,
        /// How many ids one call of confirm or remove takes.
        most_ids: u32,
    }
);
dto!(
    /// POST /recovery/confirm and /recovery/remove. Ids of `OffItem`.
    pub struct OffIds {
        ids: Vec<Id>,
    }
);
dto!(
    pub struct OffResult {
        id: Id,
        done: bool,
        /// Why not: a code as in the errors of all calls. Empty when it is done.
        code: String,
        message: String,
    }
);

secret_dto!(
    /// What the console sends on its socket: one line of JSON. Without `recover` it only asks for the state.
    #[derive(Default)]
    pub struct ConsoleRequest {
        #[serde(default)]
        recover: Option<RecoverRequest>,
        /// An owner lost the phone or the password. The answer is in `recovered` too, with `off` 0.
        #[serde(default)]
        reset_owner: Option<ResetOwnerRequest>,
    }
);
shown!(ConsoleRequest);
secret_dto!(
    /// Accepts the recovery. The named person gets a new emergency account and is the only owner.
    pub struct RecoverRequest {
        shares: Vec<String>,
        owner_username: String,
        owner_password: String,
    }
);
shown!(RecoverRequest);
secret_dto!(
    /// Gives an existing emergency account with the role owner a new password and ends its second factor and sessions.
    /// Nothing else changes.
    pub struct ResetOwnerRequest {
        shares: Vec<String>,
        owner_username: String,
        owner_password: String,
    }
);
shown!(ResetOwnerRequest);
secret_dto!(
    /// The console shows the code once. With name, password and code the owner sets up the second factor on the
    /// normal sign-in page.
    pub struct Recovered {
        owner_username: String,
        enrol_code: String,
        /// How many rows are switched off now.
        off: u64,
    }
);
shown!(Recovered, off);
dto!(
    /// Which way back the server would accept with enough shares. Both false: none, as when the vault is sealed or was
    /// never set up. Only the socket of the console says it.
    #[derive(Default, Copy, Eq)]
    pub struct WaysBack {
        /// A new local account with the role owner (ADR 0005).
        recover: bool,
        /// A new password for an owner who has an emergency account (ADR 0006).
        reset_owner: bool,
    }
);
secret_dto!(
    /// The answer on the socket, one line of JSON.
    pub struct ConsoleAnswer {
        status: Status,
        #[serde(default)]
        ways: WaysBack,
        #[serde(default)]
        recovered: Option<Recovered>,
        /// Code and text when something was refused.
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: Option<String>,
    }
);
shown!(ConsoleAnswer, status, ways, code);
