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
