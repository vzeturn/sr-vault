//! A small time server inside the test network. A machine reaches it at the gateway address, which is the loopback of
//! the container.

/// `perl -e SCRIPT PORT MARK`: answers on 127.0.0.1:PORT with the time of the container and adds a line to MARK for
/// each answer. It goes on in the background and prints its process number.
pub(super) const SCRIPT: &str = r#"
use strict; use warnings; use Socket;
my ($port, $mark) = @ARGV;
socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "socket: $!\n";
bind($s, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!\n";
my $child = fork();
die "fork: $!\n" unless defined $child;
if ($child) { print "$child\n"; exit 0 }
open STDIN, "<", "/dev/null"; open STDOUT, ">", "/dev/null"; open STDERR, ">", "/dev/null";
while (1) {
    my $peer = recv($s, my $q, 512, 0);
    next unless defined $peer && length($q) >= 48;
    my $stamp = pack("N N", time() + 2208988800, 0);
    my $head = pack("C C c c N N a4", 0x24, 2, unpack("x2 c", $q), -20, 0, 0, "LOCL");
    send($s, $head . $stamp . substr($q, 40, 8) . $stamp . $stamp, 0, $peer);
    open(my $m, ">>", $mark) or next;
    print $m "asked\n";
    close $m;
}
"#;

#[cfg(test)]
mod tests {
    use super::SCRIPT;
    use crate::Res;
    use std::net::UdpSocket;
    use std::process::Command;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// Ends the answerer also when the test is red.
    struct Ends(String);

    impl Drop for Ends {
        fn drop(&mut self) {
            let _ = Command::new("kill").arg(&self.0).status();
        }
    }

    #[test]
    fn the_time_server_answers_a_request_as_a_client_needs_it_and_nothing_shorter() -> Res<()> {
        let port = UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
        let mark = std::env::temp_dir().join(format!("sv-ntp-{}-{port}", std::process::id()));
        let started = Command::new("perl")
            .args(["-e", SCRIPT, &port.to_string()])
            .arg(&mark)
            .output()?;
        assert!(started.status.success(), "the time server did not start");
        let _ends = Ends(String::from_utf8_lossy(&started.stdout).trim().into());

        let client = UdpSocket::bind("127.0.0.1:0")?;
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        client.connect(("127.0.0.1", port))?;
        // Too short for a request: the first answer must be the one to the request after it.
        client.send(&[0x23; 47])?;
        let mut request = [0u8; 48];
        request[0] = 0x23;
        request[2] = 5;
        request[40..48].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        client.send(&request)?;
        let mut answer = [0u8; 100];
        assert_eq!(client.recv(&mut answer)?, 48);
        assert_eq!(answer[0], 0x24, "version 4, mode server, no alarm");
        assert_eq!(answer[1], 2, "stratum");
        assert_eq!(answer[2], 5, "the poll of the request");
        assert_eq!(answer[24..32], request[40..48], "originate");
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        for at in [32, 40] {
            let sent =
                u32::from_be_bytes([answer[at], answer[at + 1], answer[at + 2], answer[at + 3]]);
            assert!(
                u64::from(sent).abs_diff(now + 2_208_988_800) <= 5,
                "time at {at}"
            );
        }
        client.set_read_timeout(Some(Duration::from_millis(300)))?;
        assert!(client.recv(&mut answer).is_err(), "one answer only");
        std::fs::remove_file(mark)?;
        Ok(())
    }
}
