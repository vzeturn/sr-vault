//! Work of every minute.
use crate::state::App;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};

pub async fn run(app: Arc<App>, mut stopped: watch::Receiver<bool>) {
    let mut clock = interval(Duration::from_secs(60));
    clock.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let last = tokio::select! {
            _ = stopped.wait_for(|s| *s) => true,
            _ = clock.tick() => false,
        };
        let a = Arc::clone(&app);
        if tokio::task::spawn_blocking(move || minute(&a))
            .await
            .is_err()
        {
            tracing::error!("the work of a minute stopped with a panic");
        }
        if last {
            return;
        }
    }
}

/// One failing part does not keep the others from running.
pub fn minute(app: &App) {
    app.limiter.sweep();
    app.sync_auth(&app.life());
    if app.vault.status().failed {
        tracing::error!("the storage failed; the server starts again");
        app.restart.notify_one();
    }
    app.denials.flush(&app.vault);
    // Secrets whose recovery window is over are removed.
    let v = &app.vault;
    if let Err(e) = v.purge_due()
        && !matches!(e, sv_core::Error::Sealed | sv_core::Error::NotInitialised)
    {
        tracing::error!(error = %e, "deleted secrets cannot be removed");
    }
    if let Err(e) = v.watch_save()
        && !matches!(e, sv_core::Error::Sealed | sv_core::Error::NotInitialised)
    {
        tracing::error!(error = %e, "the watch cannot be written");
    }
    crate::withdrawals::minute(app);
    crate::outbound::refresh(app);
    if let Ok(auth) = app.auth()
        && let Err(e) = auth.purge(app.now())
    {
        tracing::error!(code = e.0, "old sign-in records cannot be removed");
    }
    crate::restore::expire(app);
    match app.tls.refresh(&app.config) {
        Ok(true) => tracing::info!("the internal CA made a new server certificate"),
        Ok(false) => {}
        Err(e) => tracing::error!(error = %e, "the server certificate cannot be renewed"),
    }
}
