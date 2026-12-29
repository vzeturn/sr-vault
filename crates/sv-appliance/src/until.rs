//! A connection that is given up after a fixed time in all, also when the other side sends a little now and then.
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// How long the menu waits for one answer of the vault. It asks two things for one picture.
pub(crate) const LOOK: Duration = Duration::from_secs(2);

pub(crate) trait Timed: Read + Write {
    /// How long one step may take.
    fn limit(&self, left: Duration) -> io::Result<()>;
}
impl Timed for TcpStream {
    fn limit(&self, left: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(left))?;
        self.set_write_timeout(Some(left))
    }
}
impl Timed for UnixStream {
    fn limit(&self, left: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(left))?;
        self.set_write_timeout(Some(left))
    }
}

pub(crate) struct Until<S> {
    stream: S,
    end: Instant,
}
impl<S: Timed> Until<S> {
    pub(crate) fn new(stream: S, end: Instant) -> Self {
        Self { stream, end }
    }
    fn go_on(&self) -> io::Result<()> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.limit(left)
    }
}
impl<S: Timed> Read for Until<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.go_on()?;
        self.stream.read(buf)
    }
}
impl<S: Timed> Write for Until<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.go_on()?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A vault that hangs, and one that sends a byte now and then: both would hold the menu without a limit in all.
    #[test]
    fn neither_silence_nor_a_byte_now_and_then_goes_past_the_end() {
        for drips in [false, true] {
            let (here, mut there) = UnixStream::pair().unwrap();
            let sender = std::thread::spawn(move || {
                let end = Instant::now() + Duration::from_secs(3);
                while Instant::now() < end {
                    if drips && there.write_all(b"x").is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
            let since = Instant::now();
            let mut c = Until::new(here, since + Duration::from_millis(400));
            assert!(c.read_to_end(&mut Vec::new()).is_err(), "drips: {drips}");
            let took = since.elapsed();
            assert!(took >= Duration::from_millis(350), "{took:?}");
            assert!(took < Duration::from_secs(2), "{took:?}");
            assert_eq!(
                c.write(b"x").unwrap_err().kind(),
                io::ErrorKind::TimedOut,
                "nothing more after the end"
            );
            drop(c);
            sender.join().unwrap();
        }
    }
}
