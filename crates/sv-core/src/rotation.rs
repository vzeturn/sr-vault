//! What the rotation engine needs of a secret: all labelled values in one read, and one step of a run
//! (record of the run, labels, summary) in one transaction. Only the server itself may use it.
use crate::{
    crypto::SecretBytes,
    engine::Tx,
    error::{Error, Result},
    model::*,
    secrets::{SecretRec, by_id, check_live, done},
    vault::Vault,
    versions::check_new,
};
use sv_types::*;
use uuid::Uuid;

/// The values of one secret for a rotation.
pub struct RotationRead {
    pub revision: u64,
    pub name: String,
    pub rotation: Option<RotationSummary>,
    pub versions: Vec<(VersionRecord, SecretValues)>,
}

/// What a step does to the labels.
pub enum RotationStep {
    Keep,
    PutPending(SecretValues),
    /// These values become AWSCURRENT, and AWSPENDING ends.
    Promote(SecretValues),
    /// AWSPENDING ends. The version stays in the history.
    EndPending,
}

/// One row of a collection that is written in the same transaction.
pub struct RotationRow {
    pub collection: String,
    pub key: String,
    /// Gets the number of the version that had AWSPENDING before the step.
    pub value: Box<dyn FnOnce(Option<u32>) -> Result<SecretBytes> + Send>,
}

fn only_server(ctx: &Context) -> Result<()> {
    match ctx.actor.kind {
        ActorKind::System => Ok(()),
        _ => Err(Error::Denied),
    }
}

impl Vault {
    /// The labelled versions and the listed ones, with their values. One audit record.
    pub fn read_for_rotation(&self, ctx: &Context, id: &str, also: &[u32]) -> Result<RotationRead> {
        only_server(ctx)?;
        let (ctx, target, also) = (ctx.clone(), by_id(id), also.to_vec());
        self.writer.submit(move |tx| {
            let action = "secret.rotation_read";
            let (id, rec) = tx.secret_for(&ctx, &target, &[Capability::Rotate], action)?;
            check_live(&rec, None)?;
            if rec.unproven.is_some() {
                tx.deny(&ctx, &rec, action, "unproven");
                return Err(Error::Denied);
            }
            let labels = [STAGE_CURRENT, STAGE_PENDING, STAGE_PREVIOUS];
            let mut versions = Vec::new();
            for v in &rec.versions {
                if also.contains(&v.version) || v.stages.iter().any(|s| labels.contains(&&**s)) {
                    versions.push((v.clone(), tx.open_version(&id, v.version)?));
                }
            }
            let numbers: Vec<String> = versions.iter().map(|v| v.0.version.to_string()).collect();
            tx.log(&ctx, done(action, &rec).list("versions", &numbers));
            Ok(RotationRead {
                revision: rec.revision,
                name: rec.name.clone(),
                rotation: rec.rotation.clone(),
                versions,
            })
        })
    }

    /// One step of a run: labels, summary and the row of the run, all or nothing. The revision of the secret
    /// goes up by one, and the new one is returned. `StaleRevision` when somebody changed the secret since.
    pub fn rotation_step(
        &self,
        ctx: &Context,
        id: &str,
        expected: u64,
        step: RotationStep,
        summary: Option<RotationSummary>,
        row: RotationRow,
    ) -> Result<u64> {
        only_server(ctx)?;
        if let RotationStep::PutPending(v) | RotationStep::Promote(v) = &step {
            check_new(&NewVersion {
                values: v.clone(),
                stages: Vec::new(),
                token: None,
            })?;
        }
        let (ctx, target) = (ctx.clone(), by_id(id));
        self.writer.submit(move |tx| {
            let action = "secret.rotation_step";
            let (id, old) = tx.secret_for(&ctx, &target, &[Capability::Rotate], action)?;
            tx.writable()?;
            check_live(&old, Some(expected))?;
            let mut rec = old.as_ref().clone();
            let pending = rec.with_stage(STAGE_PENDING).map(|v| v.version);
            // Before the labels: the limit of versions never takes one that is part of a run.
            if summary.is_some() {
                rec.rotation = summary;
            }
            let mut event = done(action, &rec);
            match step {
                RotationStep::Keep => {}
                RotationStep::PutPending(values) => {
                    let v = tx.rotation_version(&ctx, &id, &mut rec, values, STAGE_PENDING)?;
                    event = event.detail(STAGE_PENDING, v);
                }
                RotationStep::Promote(values) => {
                    let same = match pending {
                        Some(n) => {
                            let same = tx.open_version(&id, n)?.encode() == values.encode();
                            same.then_some(n)
                        }
                        None => None,
                    };
                    let v = match same {
                        Some(n) => {
                            rec.move_stage(STAGE_CURRENT, Some(n))?;
                            n
                        }
                        None => tx.rotation_version(&ctx, &id, &mut rec, values, STAGE_CURRENT)?,
                    };
                    rec.move_stage(STAGE_PENDING, None)?;
                    event = event.detail(STAGE_CURRENT, v);
                }
                RotationStep::EndPending => {
                    rec.move_stage(STAGE_PENDING, None)?;
                    event = event.detail(STAGE_PENDING, "removed");
                }
            }
            if let Some(r) = &rec.rotation {
                event = event.detail("state", format!("{:?}", r.state).to_lowercase());
            }
            let rec = tx.save(id, rec)?;
            tx.kv_apply(vec![KvOp::Put {
                collection: row.collection,
                key: row.key,
                value: (row.value)(pending)?,
                expires_at: None,
                expected: None,
            }])?;
            tx.log(&ctx, event);
            Ok(rec.revision)
        })
    }
}

impl Tx<'_> {
    fn rotation_version(
        &mut self,
        ctx: &Context,
        id: &Uuid,
        rec: &mut SecretRec,
        values: SecretValues,
        stage: &str,
    ) -> Result<u32> {
        let new = NewVersion {
            values,
            stages: vec![stage.to_owned()],
            token: None,
        };
        let (v, _) = self.add_version(ctx, id, rec, &new, "secret.rotation_step")?;
        Ok(v.version)
    }
}
