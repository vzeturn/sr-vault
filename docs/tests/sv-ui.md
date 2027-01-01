# sv-ui: test cases

Written before the code. "host" = `cargo test -p sv-ui`, "browser" = the driver in `crates/sv-ui/tests/browser` (Rust, DevTools protocol) on the built files under the CSP; the README of the crate has the command.

| # | Case | Where |
|---|---|---|
| 1 | Every text exists in Vietnamese and English, is not blank, and has the same placeholders in both | host |
| 2 | Vietnamese texts have diacritics; a text equal in both languages is on a short list of names (URL, TOTP...) | host |
| 3 | Every character of both catalogues is covered by a bundled font range | host |
| 4 | WCAG 2.2 AA contrast for all token pairs in use, light and dark: 4.5 for text, 3 for control borders, icons and focus | host |
| 5 | Light and dark define the same tokens; no colour literal outside the token file | host |
| 6 | Route text to Route and back; an unknown route shows "page not found"; a broken percent code does not panic | host |
| 7 | A folder or search text with &, #, %, spaces or Vietnamese letters cannot add a query parameter to an API path | host |
| 8 | 30 s countdown: visible at 29.9 s, gone at 30 s, gone when the clock jumps forward, gone when it jumps back before the start | host |
| 9 | Session: warn 2 minutes before the end, sign out at the end; the server clock is used, not the PC clock | host |
| 10 | Address check: IPv4 CIDR, host bits, gateway in the subnet, DNS, VLAN 1 to 4094; the link to the new address is built only from a checked address | host |
| 11 | Error with an unknown code, an HTML error page or an empty body gives a plain sentence and no raw text | host |
| 12 | Debug output of types that hold passwords, shares, codes and tokens has no content | host (sv-types, sv-ui) |
| 13 | "Use in code": the colours keep the code as the server wrote it, every note and every reason has a sentence, the address asked for holds the id and fixed words only (the code itself: docs/tests/sv-samples.md) | host |
| 14 | Mock API: sign-in, reveal without a reason, approval needed, step-up needed, network change; answers decode into sv-types | host, feature mock |
| 15 | Mock feature in a release build does not compile; release wasm has no mock data | build |
| 16 | No inline script, inline style, event attribute or outside address in the built files | host (sv-ui-dist) + build |
| 17 | Release build starts under the CSP with no violation and no request to another host | browser |
| 18 | Value is masked; reveal asks for a reason; after 30 s it is out of the page; closing the panel removes it at once | browser |
| 19 | Clipboard is written and cleared after 30 s; if the browser refuses, the page says so | browser |
| 20 | Sign-in: SSO first; after a failed SSO the LDAP sentence is shown; emergency access is behind a small link | browser |
| 21 | Network change: countdown, link to the new address, return to the old settings at 0 | browser |
| 22 | A name with `<img onerror>` or `<script>` is shown as text | browser |
| 23 | Keyboard only: skip link, Ctrl+K, arrows, Escape, focus returns to the opener | browser |
| 24 | 1920, 1280 and 390 px: no horizontal scrolling of the page; light and dark | browser |
| 25 | States: empty, loading, error with retry, no permission, sealed while in use | browser |
| 26 | Two quick clicks on a send button send one request | host (guard) + browser |
| 27 | A late answer of an older request does not replace a newer one | host (sequence guard) |
| 28 | Brand palette: any accent and link colour with any accepted dark ground keeps every derived pair at WCAG AA; a colour that cannot work is refused | host |
| 29 | Only `#rrggbb` is taken as a brand colour, so nothing else reaches the style sheet | host |
| 30 | Uploaded SVG with a script: shown through `<img>` only, the script does not run, the markup is not in the page | browser |
| 31 | Logo slot keeps half the logo height free; without a logo the product name stands there | browser |
| 32 | Back to default removes colours, logos and fonts from the page | browser |
| 34 | Setup: the vault stays closed until enough different shares came back; a wrong or repeated share does not count; a reload asks again | mock test, browser |
| 35 | Replaced shares: old ones stay valid until enough new ones came back; the values leave the page before the entry | browser |
| 36 | Audit chain: complete, damaged, and complete without comparison (with the way to log forwarding) | mock test, browser |
| 37 | An edit that weakens a secret becomes a request; a protected folder is known to the server only; new values are not sent with it; nobody decides on an own request | logic test, mock test, browser |
| 38 | Two accounts without a link cannot approve each other; the sentence says why; link and unlink; a link of the sign-in service cannot be removed | mock test, browser |
| 39 | Typed text and open dialogs survive a refresh of the session and a repeated confirmation of identity | browser |
| 40 | Confirming identity at the identity provider starts by a POST with the CSRF token; the page follows only an https address | logic test, browser |
| 33 | Automatic accessibility rules (axe-core, WCAG 2.2 A and AA) on all screens, three widths, light and dark | browser |
| 41 | Automatic sign-in goes only when the setting is on, a provider is set up, nobody signed out in this tab, the last try is over 10 minutes ago, and the note of the try was really stored; a clock that was set back counts as "just now" | host, browser |
| 42 | Never automatic: `/signin?manual=1`, after a refused answer (`/?refused=`), after signing out or an idle end, sealed, setup; coming back or reloading without a session shows all ways in | browser |
| 43 | "Sign in another way" stops the way to the provider; if the page is still there after 10 seconds, all ways are shown | browser |
| 44 | The page asked for is handed over and only a page of this vault is followed afterwards (`//host`, `/\host`, `%2f`, `..`, `/api`, `#`, longer than 512) | host |
| 45 | `/signin/microsoft`: code and state leave the address at once; the code goes only to the token address of one tenant at login.microsoftonline.com; only the ID token goes to the vault; nothing of it is in storage or in the console | host, browser |
| 46 | Every refusal of Microsoft (consent, assignment, address type, unknown app or tenant, expired, cancelled, unreachable, opened twice) and of the vault (unknown key, other browser, clock) has a sentence that says what to do, and a way to the other ways in | host, browser |
| 47 | First Microsoft sign-in asks once for the directory password; a wrong password keeps the page | browser |
| 48 | Key list: RSA signing keys only; an empty, damaged or endless list is not sent; the daily report of an administrator goes through the Microsoft page and comes back | host, browser |
| 49 | Microsoft settings: half an id cannot be saved; there is no field for a secret; a key is accepted or removed only after a fresh code, and not when it changed in between | host, mock test, browser |
| 50 | SAML: a file that is no metadata is refused; tenant and end date are shown as read; settings that the page does not show are kept | host, browser |
| 51 | After many wrong codes a second field for the next code opens, at sign-in and at step-up; the page never says which code was wrong | mock test, browser |
| 52 | Wrong codes since the last sign-in are shown until they are confirmed, and are gone after signing out | mock test, browser |
| 53 | Readiness: "not tested" has its own sign, word and frame, is never counted as passed, and counts as open where it blocks | host, browser |
| 54 | A run shows the addresses first and sends only the ones that stayed chosen; progress; a run that is under way already is followed; leaving the page ends the questions | host, mock test, browser |
| 55 | A recommendation fills in the settings form and saves nothing; an unknown field or a wrong kind changes nothing; an unknown path opens nothing | host, browser |
| 56 | Results of a browser are marked with whose browser it was; a check that the CSP or a missing id prevented is "not tested", not "failed" | browser |
| 58 | A right on all folders goes to the vault as "/", and an empty text is refused by the mock as by the vault; opened again it stays the same right | browser |
| 57 | Measured at 390, 768, 1280 and 1920 px, light and dark, on all screens: no text over an icon or another text, nothing cut off, no sideways scrolling, no empty cell in a grid of figures, field text in normal weight, WCAG AA | browser |
| 59 | A part that is switched off has no menu entry, page, tab, button or link; its address shows "page not found" and nothing else; its calls do not leave the page. One list decides (`src/parts.rs`). Following every link of the pages ends nowhere at "not found" | host, browser |
| 60 | Every call of the pages has a route on the server, and every path written in the pages is in the list of calls; a call without a route is found; a part that the server has completely is not left switched off by mistake | host (tests/calls.rs) |
| 61 | An approved change of the protection is made by the one who asked: the panel says that it is approved, the editor fills it in, and it is saved without another request; the approval alone changes nothing, and it works once, for this edit and this person only | mock test, browser |
| 62 | A number that the server does not know is shown as "not available", never as 0; each warning of the server has a sentence, and a link only to a page that is there | browser |
| 63 | Every action in the audit log and every refusal that the server can send has words in both languages | host (tests/calls.rs) |
| 64 | A request that lowers the protection of a secret is marked in the list and in the dialog of approvals | browser |
| 65 | A link that a person confirmed with the directory password is named so, and an administrator can remove it; a link of the sign-in service cannot be removed | browser |
| 66 | Microsoft settings show the redirect address as the server answers it, with a copy button; the test sign-in cannot start before both ids are saved; the switch "on" stays locked, with the reason next to it, until the ids are saved, a test has passed and still counts, an emergency account works and SAML is off | mock test, browser |
| 67 | A test sign-in comes back to the page of the test only when this tab started it (first characters of the state, used once); it says which account answered and that nobody was signed in; a failed test says why in both languages; without a session it says so and sends nothing | host, browser |
| 68 | What Microsoft refuses is handed to the vault for the audit, with the state and never with a code or token; the page shows its own sentence for it, not the text from the address | host, browser |
| 69 | First link: after the password both names are shown before the code is typed; names that differ say that an administrator has to confirm; "another account" asks Microsoft for the account again | browser |
| 70 | A link that waits says until when, lets the person into the vault with the directory account, and does not say that Microsoft works already | browser |
| 71 | Administrators see waiting links with both accounts, accept with a fresh confirmation and a code of their own app in the call, or refuse; nothing is shown when nothing waits | mock test, browser |
| 72 | A signing key is accepted or removed only with a code in the same call; a removed key stays in the list with its name and can be accepted again | mock test, browser |
| 73 | The emergency way is on the sign-in page in every situation, also when the server names no other way in | browser |
| 74 | The page of a waiting restore opens without a sign-in and while the vault is sealed; shares go one by one, the field is empty after each, no share stays in the page, the address or the storage; the page says how many this browser gave and that all holders use the same browser | mock test, browser |
| 75 | A share that does not fit is refused; when the vault drops the shares of this browser, the page says that all have to be entered again; a damaged backup, one that is no longer waiting, a sealed vault and an owner without the right each have their own sentence | browser |
| 76 | After the last share the page waits until the server has started again, then forgets the old session and shows the page for opening the vault; when the server stays away, it says what to look at | browser |
| 77 | On a new machine the setup page leads to the restore: setup code and file, the code goes in a header and is wiped; a wrong code, a file that is no backup and a machine that is set up already each have their own sentence | mock test, browser |
| 78 | Only an owner can begin or cancel a restore; an administrator is told so; an operator can make a backup and see the list, but cannot download, restore or seal | mock test, browser |
| 79 | Daily backup: on or off, time in UTC with the time of this PC next to it, 1 to 60 to keep; 24:00, 7:5, 0 and 61 are not sent; the page says that a backup on the same disk is no backup | host, mock test, browser |
| 80 | The warnings about a failed, switched-off or old backup and about a restore in the last day have words in both languages and lead to the right page | host, browser |
| 81 | While the status says the vault waits for its recovery, only the waiting page shows: no sign-in, no field for a share; it asks again until that is over, and no session is loaded meanwhile | browser |
| 82 | After a recovery the sign-in page names the ways that are off and keeps the emergency account; their refusal has words in both languages | host |
| 83 | The owner's list after a recovery: a lost or unclear row cannot be confirmed; one call takes no more ids than the server says; nothing picked sends nothing; a row that cannot be read fails the whole list; each refusal stands at its row; an empty list shows nothing | host, browser |
| 84 | Confirm and remove ask for the second factor before each call, remove asks once more; only the owner sees the list | browser |

### Setting up first, then strict: the pages (ADR 0006)

How it can go wrong: run twice (double click, finish twice), two tabs at once, stopped half way (reload, closed browser, restart of the server), empty or unknown value (progress not loaded, unknown error code), old data (server without the new fields), no connection (restart), wrong permission (setup code wrong or ended).

| # | Case | Where |
|---|---|---|
| 85 | The step of the guide follows Status and /setup/progress: not set up = keys; shares not typed back = shares; each missing step its page; nothing missing = finish; progress not read yet = waiting, never the open vault; setup_open false (also an older server) = no guide | host |
| 86 | From the first start to the open vault without a dead end: the second factor is set up by itself with the name, password and setup code the page holds; no code of an administrator is asked while setting up | mock test, browser |
| 87 | Reload or another browser at each step: the guide goes on where the server says and asks for what it does not hold (sign-in of the owner; setup code, with where it is seen) | mock test, browser |
| 88 | Twice: a button is off while its call runs; finish twice is refused the second time; a refusal reads status and progress again, so a second tab that finished or started again is followed | mock test |
| 89 | Wrong or empty setup code: an empty one is not sent; a refused one has words and the field stays | mock test, texts |
| 90 | Restart: with can_restart a button and a warning to have the key shares at hand, without it words for the machine; a server that is gone leaves the guide on screen; back and sealed = the shares are asked in the guide | host, mock test, browser |
| 91 | Clock: up to 30 s apart nothing; more, or clock_differs, both times and the difference in words; the button to set it only with can_set_clock, else words for the machine | host, mock test |
| 92 | On every step of the guide: owner anew (password twice, at least 14 characters), start again (asks first), where the setup code is | mock test, browser |
| 93 | Name, password and setup code are held in memory only, are zeroized after finish and start again, and are never put in the URL or the browser storage | host, review |
| 94 | Finish refused because a step is missing: progress is read again and the guide goes to that step | mock test |
| 95 | Sign-in without a second factor after the setup: what the enrolment code is, who makes it, how long it is good, what to do without it, also for the only owner | browser |
| 96 | Lost phone and forgotten password on the sign-in and code page: local, directory and Microsoft accounts each with what is true for them | host, browser |
| 97 | New local account: code, valid until, new code, a text to send with address and name and never the password | host, browser |
| 98 | Every new text in both languages; the sentences that say where the code or the recovery is found are keys of `place.*` only | host |
| 99 | An enrolment code for a name the server does not know (a directory person who has not tried to sign in yet): words that say so, no code; a new code for a person who has set up the 6-digit code warns that the old one ends | mock test, browser |
| 100 | "Tạo mã mới" in the hand-over dialog: the code, its end and the text to send change together; a refused call keeps the old code on screen with its error line | browser |
| 101 | The way through the pages that a help text names is made of the names the pages show; the text to send has no mark for a password | host |
| 102 | A vault where local accounts are the only way (new vault): the sign-in page is their form with the two help lines, not a notice and an emergency link | mock scene `onlylocal`, browser |
| 103 | No page calls the local account by a second name | host |
| 104 | A six digit code is refused and the clocks are more than 30 s apart: both times, the difference and what to do beside the refusal, at sign-in, at the confirmation again and at the link of an account | browser |
| 105 | A refused code with clocks that agree, or a request for a second code: nothing about the clock; in the guide only the guide's own block | browser, review |
| 106 | The clock cannot be read again, or the server sends an absurd time: the last difference stays, no panic | review |
| 107 | Waiting for the server after the restart or after a restore: no reload at first; after about a minute one sentence about the new certificate and "Tải lại trang" | host, browser |
| 108 | The server is back before the minute is over: the page goes on by itself and shows no reload | browser |
| 109 | After the restart, the guide's unseal form says that the server has restarted; it does not say to have the shares ready before restarting | browser |
| 110 | The page for the 6-digit code inside the guide goes back to the password, not to ways of signing in that the guide does not have | browser |
| 111 | Never two fields for the setup code on one page: while the clock help asks for it, the step does not; after the clock was set the step sends the held code | browser |
| 112 | A single sign-on that is not Microsoft has its own lines under "Quên mật khẩu?" and "Mất điện thoại?", with its name; the Microsoft link page keeps its own | browser, review |
| 113 | The button that starts again does not speak of deleting: old files are kept | browser |
| 114 | Before sign-in (guide, sign-in, unseal) a message lies over no button, link or field, at 1280 and at 390 px; only the newest one is shown | browser |
| 115 | A key share on screen breaks only by width, never after a "-" | picture |
| 116 | On the last step of the guide only what was checked has a tick; what will hold from now on is a plain list | picture, review |
| 117 | While the server restarts: no warning to read first, no code field, the button is off | browser |
| 118 | The clock difference is rounded to the nearest unit: 29, 31, 90 s in seconds; 299, 300 and 301 s all read as 5 minutes | host |
| 119 | The button that confirms the 6-digit code inside the guide says so; it does not say "sign in" | browser, picture |
| 120 | A vault not yet set up with a backup file waiting: "Gửi tệp sao lưu khác" shows the file step again; a wrong file, the link, then the right file: the right one waits and takes shares. A running vault keeps the line about the System page and has no link; while the server has not said which it is, neither is shown | host, browser `restore-again`, server K24 |
| 121 | A wrong server clock at sign-in: the words name "Đổi mạng" and "Máy chủ giờ (NTP)" on the screen of the server (or what the form of the product has), and the machine that runs the virtual machine | host, picture |
| 122 | Wrong clock inside the guide: the heading of the step comes first, then the warning; above the field of the setup code a sentence says to look at the own clock first | browser `guide-clock` |
| 123 | The page "sign-in needs the 6-digit code first" has the link back to the sign-in options | browser `signin` |
| 124 | The local account has one name in pages, message to send, console and manuals: the link, its title, step 2 of the message and the Microsoft way back quote the same words | host |
| 125 | New enrolment code for a person, both forms of the sentence; the English restore lines; the kept old data; the trade of automatic unsealing: the words of the design look | review, picture |
| 126 | After "start again" the page waits ("Máy chủ đang khởi động lại..."), never says the server cannot be reached, and goes on to step 1 by itself | browser setup |
| 127 | After the last share of a restore: the same wait, then on with the message of the restore; reload is offered after about a minute | browser restore-again |
| 128 | After a sign-in the last page opens only if this person may see it, else their first page; one folder or secret only for the person who had it open | host route, browser next-person |
| 129 | A countdown (shown value, clipboard) starts with the full time | browser reveal |
| 130 | The last step after the browser was closed: title "Đăng nhập lại để hoàn tất", without "mà bạn vừa tạo" | browser next-person |
| 131 | Every action that the server and the console write to the audit log has words, vi and en | host texts |
| 132 | The warning about wrong codes begins "Nếu chính bạn gõ nhầm thì không cần làm gì." | host texts |
| 133 | What was typed in the first steps (setup code, password) goes as soon as the page learns that they are over: finished, restored or started again in another page | `state_tests.rs` |
| 134 | It stays in the steps, over the restart of step 4 (sealed, setup open) and before the vault is made | `state_tests.rs` |
| 135 | It goes when this page starts again or restores, and when the server says "restarting"; no connection and a wrong code leave it | `state_tests.rs` |
| 136 | Every status from the server goes through the one place that wipes | `state_tests.rs` |
| 137 | An owner without a right on any folder opens the secrets: told first, the form for the right is filled in, after it the first secret can be added; other people and an owner with a right see the ordinary page | `pages/secrets.rs`, the walk of sv-server (B4) |
| 138 | A secret is saved in a folder without the right to write: the form says which right is missing and where it is given | review, picture |
| 139 | While the key shares are shown the page says not to close it and the browser asks before it leaves; on the next page neither, there it says how to get new shares, and nothing about a forgotten password | the walk of sv-server (`shares_kept`) |
| 140 | A person without a right opens the secrets: the page does not say that there are none | the walk of sv-server (picture 22) |
| 141 | Lists name nobody "unknown" or by a part of the server | review, picture |
| 142 | "Loại" is changed again and again in the editor of a secret, before and after typing, adding a row and a refused save: the rows follow, nothing stops. Fields made by an effect live as long as a row holds them | `tests/rows.rs`, browser |
| 143 | A row that goes, a new set of rows and a closed editor wipe the values | `tests/rows.rs` |
| 144 | The page fails all the same: nothing that was shown stays, a page says so in the language of the person and has a way to load again and one to the overview; both work | browser, picture |
| 145 | Every button of every page is pressed, every list, box and field in the dialog behind it is changed twice: no failure in the browser console | browser |
| 146 | An empty or wrong colour is no value for the colour picker: it shows black, the text field keeps what was typed | browser |
| 147 | "Thiết lập ban đầu": each of the five steps says done or not from the settings of now; the line on the overview goes when all are done; only an owner has the page | browser, picture, `tests/said.rs` (menu) |
| 148 | The certificate has not the address in the browser: a red line says so, the form is filled so that its button repairs it; a name with a star covers one part only | `tests/said.rs`, browser |
| 149 | The vault has a new address, SAML was saved for the old one: the page says so and one button changes both values | browser |

## Tags, version labels and deletion on the secret page (tests/secret_pages.rs)

| # | Case | How |
|---|------|-----|
| SP1 | Only labels of one's own can be removed; no label whose name starts with "AWS" has the button | unit |
| SP2 | The waiting time offered is 7 to 30 days, 30 first; a value outside or not a number gives 30; the day shown is now plus that many days | unit |
| SP3 | The tag, the words of the description and "removed ones" reach the list call, encoded; empty ones are left out | unit |
| SP4 | The two new calls are allowed, with another verb they are not | unit |
| SP5 | Tags, descriptions and labels with markup are shown as text (no `inner_html` on the pages) | review |
| 150 | "Cho lập trình viên": every language with both ways has code with the address of this vault in it, and the code of a changing password has the rotation sentence | `pages/developers.rs` |
| 151 | The sample of that page is made in the page from `sv-samples` with an example name: it holds no secret value, only the names of the environment variables of the sign-in | `pages/developers.rs` |
| 152 | "My reads" holds only events of the person signed in; another person, also with the same shown name, is not in it (attack) | `pages/developers.rs` |
| 153 | "Reads of my machines" holds only applications that may read the chosen secret | `pages/developers.rs` |
| 154 | Only secrets that the person manages are offered for the history: the server refuses the others (attack) | `pages/developers.rs` |
| 155 | The errors table has 401, 403, 404, 409, 429 and 503 (sealed), each with a meaning and what the code does, in both languages | `pages/developers.rs` |
| 156 | The seconds of refused sign-ins on the page are the ones of `docs/aws-parity.md` | `pages/developers.rs` |
| 157 | Every role has the page in the menu; its address leads back to it | `pages/developers.rs`, `tests/said.rs` (menu) |
| 158 | 1440 and 390 wide, light and dark, Vietnamese and English: readable, nothing wider than the window, no console error | browser, pictures |
