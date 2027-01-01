//! What may be written to the log. The own parts never log a value; the libraries below them are kept at "info",
//! because at "trace" they print headers and frames, and with them cookies and tokens.
use tracing::{Level, Subscriber};
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Layer as _, SubscriberExt as _};
use tracing_subscriber::{EnvFilter, Registry};

/// `filter` is the setting "log". One that makes no sense counts as "info".
pub fn subscriber<W>(filter: &str, to: W) -> impl Subscriber + Send + Sync + use<W>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let wanted = EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("info"));
    let safe = filter_fn(|m| {
        let own = m.target().starts_with("sv_") || m.target().starts_with("sr_vaultd");
        // The driver encrypts the connection itself, below this library, which then warns that nothing is encrypted.
        let untrue = m.target().starts_with("tiberius::client::connection");
        own || (*m.level() <= Level::INFO && !untrue)
    });
    let print = tracing_subscriber::fmt::layer().with_writer(to);
    Registry::default()
        .with(print.with_filter(safe))
        .with(wanted)
}
