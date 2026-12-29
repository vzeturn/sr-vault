//! The ways out of the machine: only to servers that the settings of the vault name.
use super::Test;
use crate::Res;
use crate::vault::Vault;

/// The gateway of the test network, which is the loopback of the container.
pub(super) const HOST: &str = "10.0.2.2";
/// Not the port of the log server that the settings name.
const PORT: u16 = 6515;
const REACHED: &str = "/vm/reached";

/// `perl -e SCRIPT PORT MARK`: takes connections on 127.0.0.1:PORT, closes them and adds a line to MARK for each. It goes
/// on in the background.
const SCRIPT: &str = r#"
use strict; use warnings; use Socket;
my ($port, $mark) = @ARGV;
socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!\n";
setsockopt($s, SOL_SOCKET, SO_REUSEADDR, 1);
bind($s, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!\n";
listen($s, 5) or die "listen: $!\n";
my $child = fork();
die "fork: $!\n" unless defined $child;
exit 0 if $child;
open STDIN, "<", "/dev/null"; open STDOUT, ">", "/dev/null"; open STDERR, ">", "/dev/null";
while (1) {
    accept(my $c, $s) or next;
    if (open(my $m, ">>", $mark)) { print $m "reached\n"; close $m }
    close $c;
}
"#;

impl Test<'_> {
    /// The machine runs with a network that lets it reach the container, and the vault is open.
    pub(super) fn ways_out(&self, vault: &Vault) -> Res<()> {
        let port = PORT.to_string();
        let started = self.host.c.run(&["perl", "-e", SCRIPT, &port, REACHED]);
        started.map_err(|e| format!("the listener did not start: {e}"))?;
        vault.test_log_server(&self.host, HOST, PORT)?;
        self.check(
            self.host.c.succeeds(&["test", "-f", REACHED]),
            "a test of the log server gets through the firewall of the machine to the address that the owner typed",
        )
    }
}
