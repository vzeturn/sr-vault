# Test cases: sv-appliance and xtask

Unit = `cargo test -p sv-appliance -p xtask` (no VM). VM = `cargo xtask vm-test`.
How a change can go wrong is listed first; the attack cases are marked (A).

## Values from outside (unit)
- Host name, interface, DNS name, time zone: normal values pass; empty, too long, spaces, quotes, new line, `;`, `../`, NUL, non-ASCII are refused (A).
- Static address: network address, broadcast address, loopback, multicast, 0.0.0.0, prefix below 8 or above 30 are refused.
- Gateway outside the subnet, equal to the address, or the broadcast address is refused. No gateway is allowed.
- DNS and NTP: unspecified, multicast and too many values are refused. VLAN 0 and 4095 are refused.
- IPv6: gateway in the subnet or link-local; multicast refused.
- An unknown field or unknown command in a request is refused (A). A line over 64 KiB is refused (A).

## Files written for the system (unit)
- networkd files for static, DHCP, VLAN and IPv6; a value can never start a new line or section (A: every rendered line is checked).
- Firewall: default drop in, out and forward; only the ports 443 and 8443 (client certificates) are open; only configured destinations are reachable; DHCP rules only with DHCP;
  an empty client list means any client, a list limits it; bans and their rest time survive a reload.
- Servers that the vault may contact: only the vault sends the list, never the console (A). Each entry is one address and one TCP port; a network,
  the loopback, link-local addresses, broadcast, port 0 and more than 128 entries are refused and the list of before holds (A). A new list closes the old ways.
  It stays over a restart, a network change and its way back. The same list again loads nothing. Rules that cannot be loaded: the old ones hold.
  A damaged file opens nothing. Every change is an event for the audit.
  In a real nftables (firewall_real.rs, `--ignored`): the named server answers on the named port, its other port and another server do not (A).
- Name servers: the second one is asked after two seconds, so a dead first one stops neither a sign-in nor the ways to the servers.
- Bans: loopback and own address refused, time limited to 24 h, list limited to 10,000.

- A list of administration networks that differs from the clients: refused with the reason; empty or the same networks: accepted (A).

## Commit-confirm (unit, fake clock)
- Change, confirm: stays. Change, no confirmation: returns after 120 s, not before.
- Confirm after the deadline, with a wrong id, twice, or from the old address is refused. The IPv6 address of before is an old address
  when the IPv4 address is new; a new IPv6 address, or any of the two when the IPv4 address stays, confirms (A; commit_tests.rs).
- A second change while one waits is refused.
- Helper crash in the window: goes on with the rest of the time. Crash and restart after the deadline: returns.
- Power cut in the window (new boot id): returns at once. Clock changes do not matter (boot time is used).
- Power cut between "write the new settings" and "delete the pending file": the confirmed settings stay.
- Applying the new settings fails: the old ones return at once. Applying the old ones fails: tried again on every tick.
- Damaged settings file: the previous copy is used; without one the network stays closed and the console says so.

## Rights on the socket (unit)
- Unknown user id: refused before a command is read (A). Server role: no permanent change, no downgrade, no previous slot, no setup code, no unlock (A).
- Unseal at the console: the server collects the shares under a cookie; the console sends it back with every later share, also after a share that was not taken, and takes no other cookie.
- Console role without the password: status only. Password: wrong refused, delay grows, expires 5 minutes after the last step of a person; a key after the end opens nothing; the server cannot renew it (A).
- While the data partition is locked only unlock, status, restart and power off work; restart and power off need no password then (an open machine asks for it).
- An event that cannot be written to the disk still reaches the audit chain; one damaged line does not lose the other events.
- A key file on the disk (no TPM): the console says so for as long as the vault runs.
- The clock is set for the server only while there is a setup code, and only to a time that can be (A); the time service forgets the time it kept; a machine without a hardware clock gets its time all the same. A clock that is not where it belongs after the start of the time service is told as not set, never as done. (Found in the VM: "systemctl clean" fails there, the service moved the clock seven hours ahead again and the answer was "done".)
- Setup code: the file of the server, shown as long as it exists. A link, a long file, control characters or small letters in it: nothing is shown (A).
- The server gets its settings file before it starts, new at every change of the network, and also when the settings are damaged.
- Debug output of a request never contains a password, key or share (A).

## Update (unit and VM)
- Good bundle passes. Changed manifest, changed payload, other key, cut file, extra bytes, wrong architecture, sizes over the slot, sizes that overflow are refused (A).
- The same or a lower version is refused; a downgrade needs the console (A).
- The slot is marked for one trial start only after the written data was read back.
- VM: healthy update stays. Update whose service never gets healthy returns to the old slot by itself.
- A slot that runs without being current and without an update in state Ready or Trial is never confirmed, however long it runs; an update cannot overwrite the good slot from there (A).
- The GRUB menu has one entry: no other version is started at the screen without the console password (A).
- grubenv: exact 1024 bytes, round trip, damaged content refused, unknown keys kept.

## Start from the disk, measured by the TPM (docs/adr/0004, unit and VM)
- Registers 4 and 9 of a recorded real start come out right; a changed grub.cfg, kernel, initramfs or command line gives another value (A).
- Damaged or cut log of the firmware, damaged kernel, data behind the signature of the kernel: refused, never a crash (A).
- The running system does not explain its own registers: nothing is calculated, the update is refused, no TPM entry changes.
- The TPM entry cannot be made: the new slot is never started.
- First start: an entry with fewer registers is replaced; an unreadable header counts as incomplete. Second start: nothing changes.
- Recovery key on another TPM: the old entries go first. During a trial start they stay, for the way back.
- The machine has lost its TPM: updates still work, the recovery key is needed anyway.

## Disk choice and unattended file (unit and VM)
- Name matches no disk, two disks, the installation medium, a read-only or too small disk: refused.
- Disk not empty: refused without `erase`, or with `erase` that names something else.
- The same setup file started again on a finished installation: refused, so a forgotten ISO never erases the vault (VM).
- TPM present and no recovery key in the file: refused before anything is erased.
- `tpm = "auto"` (also the default) without UEFI or without a TPM 2.0: refused with the cause, with or without a recovery key in the file; `tpm = "off"` installs (A).
- A recovery key with fewer than 8 different characters, or shorter than 24: refused (A).
- Every check comes before the first command that writes (unit: recorded command list).
- Damaged system image on the medium: refused before anything is erased.

## Installer and console screens (unit, scripted answers)
- Wrong disk name typed: nothing starts. Wrong values are asked again. Passwords that differ are asked again.
- Console: network change not confirmed returns; every action asks for the password.
- A way back that appears in the menu stands at its end: the numbers of the other lines stay.
- A server that hangs, or sends a byte now and then, holds the menu for less than five seconds, also when its answer changes the list.
- Both screens tell a key of a person from their own refresh.
- A clock that the system refuses to set, or that something moves back, is an error, is told as an event and does not go into the hardware clock.

## Recovery on the console (unit; one case against the console socket of the real server)
- The menu offers what the server says is open (`ways` in its answer), never more: only the recovery, only the owner step, both (the owner step first, it switches nothing off), or none. Sealed, not set up, setup open, or no answer on the socket: none.
- One case for each state of the server that has no usable owner although the vault reports nothing: account damaged, second factor damaged, recovery stopped half way, role with an end date. Each time the menu shows the recovery, and the walk from its entry ends with a new owner (against the real server).
- The recovery without a reason of the vault says in both languages that no owner can sign in, and what to try first.
- Sealed: the screen says to open the vault with the shares first, nothing is asked and nothing is sent.
- Too few shares, a wrong share, a share of another vault: refused (bad_share), nothing was changed.
- Conflict, restarting, sealed, not initialised, invalid, too large, an unknown code: each has its own words and "nothing was changed".
- The socket is gone before the step: said at once, nothing is asked. Gone in the middle (no answer): the screen says that it is not known whether it was done and to do it again.
- The code was lost: the step is done again, only the last code counts (real server).
- Going back at the warning, at any share, at the name, at either password: nothing is sent.
- An empty share, name or password is asked again; passwords that differ are asked again.
- The answer is too long or is no JSON: an error without any of its content.
- The code is on one screen, once; after it the screen is cleared. Shares and password are in no screen.
- The way in: only the console user (and root) can open the socket of the forwarder; the forwarder runs as the user of the server (unit in xtask; the running image is not covered by these tests).

## Whole system (VM, no route to the internet)
- UEFI with Secure Boot and TPM, and BIOS without TPM: unattended install, restart, status on the serial console.
- Wrong static address returns by itself after 120 s; the same with the VM switched off in the window.
- Services: sr-vaultd is started by sv-sysd after /data is mounted, never while the partition is locked (also unit); the boot does not wait for /data (unit in xtask); no failed unit; no listening port but those of the vault; no SSH server, compiler or package manager in the image.

## Events of the helper into the audit chain (unit and server test)
The server asks the helper about every 10 seconds, writes each event as an audit record "appliance.<action>" and keeps the place
it reached in the same transaction. The place is the number, the time and the action of the last stored event.
The server asks from one below that number and expects the stored event first. When it is not there, the list is another one
(new installation, restored backup, lost end of the file): the server reads it from the start. What the helper still holds is
then stored once more at most, never again and again, and new events are never held back.

- An event arrives once; the next round and a restart of the server store nothing again.
- A stop after the write and before the next question: nothing is lost or doubled.
- A stop after the answer and before the write: the events are asked again and stored once.
- Two readers at once: the second write is refused as a whole.
- Sealed: the helper is not asked; after the vault is opened the events arrive.
- 5,000 events arrive in pages, each once and in order; a page always fits what the client reads.
- Helper away, then back: nothing is lost; after some minutes without an answer the dashboard warns.
- A damaged, huge or endless answer: refused, the server goes on. Numbers that do not rise: refused (A).
- Long texts, new lines and unknown characters in an event are cut or replaced; they are data only (A).
- Numbers start again, or the helper has a longer list of another installation: read from the start, then settled.
- A wrong console password, a wrong recovery key, changed allowed networks and an installed older version appear with their names.
  An event made while the data partition was locked is kept when it opens (A).
- An auditor sees the records; the syslog sender sends them.

## Setting up first, then strict: the console (unit, scripted answers; ADR 0006)
How it can go wrong: state changes while the menu is open, going back half way, empty value, two different passwords, no connection, no answer, unknown refusal, code or secret left on screen.
- While the setup is open: the setup code, "open https://ADDRESS and type it", good until the setup is finished; no recovery line and no recovery or owner step in the menu. No address: the text says so. No code from the root service: no code line, no crash.
- Setup finished and vault open: "Owner lost the phone or the password" is in the menu. Sealed, not set up or setup open: not offered; if the state changed while the menu was open, the step says what to do first and sends nothing.
- The vault is opened in the browser while the menu stands on the screen, and nobody touches the keyboard: the list follows with the next look, so that the line "Vault: unsealed" never stands above a list without the way back. Nothing changed: the menu stays, with the entry that was chosen. (Found in the VM: the lines followed, the list did not.)
- The full recovery is offered only when the server would accept it. There is no "again" entry; a lost code of the emergency account is the owner step.
- Whether the setup is open says the server as long as it answers; the code file of the root service counts only while it does not. File put back after the finish: no code and no setup words on the screen, and the ways back are offered. Server says open but there is no file: no code line and no way back. Server away: the file decides, as at the start.
- Owner step: shares, account name, new password twice. Going back anywhere sends nothing; empty values and passwords that differ are asked again; the request has reset_owner and no recover.
- Owner step and recovery, a name or a password that is refused: the person chooses between the name and the password again with the shares kept, everything again, or going back, which sends nothing more. After five refusals the shares are gone (A: guessing the name with the shares of somebody else).
- Shares that were typed do not wait at a console that nobody uses (A): five minutes without a key at any question of these two steps, also after a refusal, end the step, wipe what was typed, clear the screen and say so. Time counts only without a key, on the serial line without a whole line, and only in this part: the screen with the code stays.
- Owner step, typing errors: a share with a wrong or missing letter and a share typed twice are asked again at once, with the reason; a password under 14 characters or with the sign-in name in it too. A share printed by the real vault passes the check. The English words of the server are on no Vietnamese screen.
- Update, older version, version before, restart, power off: above "No" and "Yes" stand what happens and the question. After an update the screen names the version and says that a restart and the key shares come next.
- Sealed, and nobody knows whether the setup is over: the screen says that the setup code shows once the vault is open. Not when it is open, waits for a recovery or already shows the code.
- Every line of the installer's progress has Vietnamese words; the journal and the serial port keep the English ones.
- Text form (serial line): the state changes while nobody types, for example the network gets its address: the menu is written again once with the new state, never when nothing changed; the five minutes for typed secrets still end (`ui/plain.rs`).
- What the helper refuses is said in the language of the console; a sentence without a translation is shown as it came (`refused.rs`).
- An update that is still being checked or written is not called ready: the words say to wait and not to restart (`console.rs`). Nothing of an update before it is shown. An older version on the medium is refused and no screen asks for a restart (VM).
- The server's settings say when the address comes from DHCP, so the certificate takes the address of now.
- Done: the code is on one screen, once, with what to do next; then the screen is cleared. Shares and password are on no screen.
- Each refusal has words that tell the next step and that nothing was changed, unknown codes included. No answer: it is not known whether it was done; do it again, only the last code counts.
- The texts and questions of the owner step do not depend on the root service (sysd), so another form of the console can use them.

## Not included in v0.1.0
Uploading an update in the browser, changing the network in the browser and banning addresses in the firewall: no page of the server asks the helper for them. The helper's requests for them exist and keep their tests above, but no line here is a promise of the product; the console is the way to update and to change the network. There is no break-glass action at the console: the emergency account of the server is the only emergency way in.
