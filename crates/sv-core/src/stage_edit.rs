//! One label on one version, changed by a person in the console. Everything is decided inside one write, so a
//! rotation that starts at the same moment cannot slip between the check and the change.
use crate::{
    Context, Error, Result, Secret, Vault,
    secrets::{by_id, check_live, done},
};
use sv_types::Capability;
use crate::model::{STAGE_CURRENT, STAGE_PENDING};

const BUSY: Error = Error::Conflict("A rotation is changing this version.");

impl Vault {
    /// `write`. `on` puts the label on the version, else takes it from there. AWSCURRENT can only be put; the other
    /// labels of AWS are not for a person. While a rotation is not over, AWSCURRENT stays and its versions are
    /// left alone.
    pub fn console_stage(
        &self,
        ctx: &Context,
        id: &str,
        version: u32,
        stage: &str,
        on: bool,
        expected: Option<u64>,
    ) -> Result<Secret> {
        let current = stage == STAGE_CURRENT && on;
        let aws = stage.to_ascii_uppercase().starts_with("AWS");
        if aws && !current {
            return Err(Error::Invalid("stage"));
        }
        crate::versions::check_stages(&[stage.to_owned()])?;
        let (ctx, target, stage) = (ctx.clone(), by_id(id), stage.to_owned());
        self.writer.submit(move |tx| {
            let action = "secret.change_stages";
            let (id, old) = tx.secret_for(&ctx, &target, &[Capability::Write], action)?;
            tx.writable()?;
            check_live(&old, expected)?;
            let mut rec = old.as_ref().clone();
            let found = rec.versions.iter().find(|v| v.version == version);
            let has = found
                .ok_or(Error::NotFound)?
                .stages
                .iter()
                .any(|s| *s == stage);
            if !on && !has {
                return Err(Error::Conflict("The version does not have this label."));
            }
            let held = rec.with_stage(&stage).map(|v| v.version);
            let pending = rec.with_stage(STAGE_PENDING).map(|v| v.version);
            let used = |n: u32| rec.rotated.contains(&n) || pending == Some(n);
            if rec.rotating() && (current || used(version) || held.is_some_and(used)) {
                return Err(BUSY);
            }
            rec.move_stage(&stage, on.then_some(version))?;
            let rec = tx.save(id, rec)?;
            let to = match on {
                true => version.to_string(),
                false => "removed".to_owned(),
            };
            tx.log(&ctx, done(action, &rec).detail(&stage, to));
            Ok(tx.view_of(&ctx, &rec))
        })
    }
}
