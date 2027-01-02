use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use sv_auth::clock::ManualClock;
use sv_server::machine::{Machine, MachineError};

/// A machine with a clock that can be set, as the appliance has one.
#[derive(Default)]
pub struct TestMachine {
    pub clock: OnceLock<Arc<ManualClock>>,
    pub restarts: AtomicUsize,
    /// The lists of servers, in order.
    pub ways: Mutex<Vec<Vec<SocketAddr>>>,
    /// The machine does not do what it is asked.
    pub broken: AtomicBool,
    /// The machine takes the list of servers and does not answer.
    pub hangs: AtomicBool,
}
impl TestMachine {
    pub fn of(clock: Arc<ManualClock>) -> Self {
        Self {
            clock: OnceLock::from(clock),
            ..Self::default()
        }
    }
}
impl Machine for TestMachine {
    fn restart(&self) -> Result<(), MachineError> {
        self.restarts.fetch_add(1, SeqCst);
        Ok(())
    }
    fn set_clock(&self, time: i64) -> Result<(), MachineError> {
        self.clock.get().ok_or(MachineError::Failed)?.set(time);
        Ok(())
    }
    fn let_out(&self, servers: &[SocketAddr]) -> Result<(), MachineError> {
        while self.hangs.load(SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if self.broken.load(SeqCst) {
            return Err(MachineError::Failed);
        }
        self.ways.lock().unwrap().push(servers.to_vec());
        Ok(())
    }
}
