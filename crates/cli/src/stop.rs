//! The signals that ask a server to stop (SIGTERM, SIGINT): the first drains it, the second
//! ends it at once. On other systems than Unix a signal ends the program at once, as before.

use std::process;
use std::time::Duration;

#[cfg(unix)]
use crate::files::Failure;
use crate::files::{Res, exit};

/// The signals, held back from every thread started after [`Stop::hold`].
pub struct Stop {
    #[cfg(unix)]
    signals: nix::sys::signal::SigSet,
}

impl Stop {
    /// Holds the signals back. Call it before any thread starts: threads inherit it.
    pub fn hold() -> Res<Self> {
        #[cfg(unix)]
        {
            use nix::sys::signal::{SigSet, Signal};
            let mut signals = SigSet::empty();
            signals.add(Signal::SIGTERM);
            signals.add(Signal::SIGINT);
            signals
                .thread_block()
                .map_err(|e| Failure::io(format!("cannot hold signals back: {e}")))?;
            Ok(Self { signals })
        }
        #[cfg(not(unix))]
        Ok(Self {})
    }

    /// Waits for a signal.
    fn wait(&self) {
        #[cfg(unix)]
        while self.signals.wait().is_err() {}
        #[cfg(not(unix))]
        loop {
            std::thread::park();
        }
    }

    /// Waits for the first signal, runs `drain` (which gives what was still open when `limit`
    /// passed) and ends the program: with 0 when nothing was cut.
    pub fn drain_and_exit(self, limit: Duration, drain: impl FnOnce(Duration) -> usize) -> ! {
        self.wait();
        eprintln!(
            "stopping: no new requests; waiting up to {} s for those that run (a second signal \
             ends them)",
            limit.as_secs()
        );
        let second = std::thread::Builder::new()
            .name("second signal".into())
            .spawn(move || {
                self.wait();
                eprintln!("stopped by a second signal");
                process::exit(i32::from(exit::IO));
            });
        if let Err(e) = second {
            eprintln!("error: cannot wait for a second signal: {e}");
        }
        let left = drain(limit);
        if left == 0 {
            eprintln!("stopped: every request was answered");
            process::exit(0);
        }
        eprintln!("stopped: {left} connections were cut");
        process::exit(i32::from(exit::IO));
    }
}
