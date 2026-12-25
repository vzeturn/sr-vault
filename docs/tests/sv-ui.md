# sv-ui: test cases

Written before the code. "host" = `cargo test -p sv-ui`, "browser" = Playwright on the built files under the CSP.

| # | Case | Where |
|---|---|---|
| 1 | Every text exists in Vietnamese and English, is not blank, and has the same placeholders in both | host |
| 2 | Vietnamese texts have diacritics; a text equal in both languages is on a short list of names (URL, TOTP...) | host |
| 3 | Every character of both catalogues is covered by a bundled font range | host |
| 4 | WCAG 2.2 AA contrast for all token pairs in use, light and dark: 4.5 for text, 3 for control borders, icons and focus | host |
| 5 | Light and dark define the same tokens; no colour literal outside the token file | host |
| 6 | Route text to Route and back; unknown route goes to the dashboard; a broken percent code does not panic | host |
| 7 | A folder or search text with &, #, %, spaces or Vietnamese letters cannot add a query parameter to an API path | host |
| 8 | 30 s countdown: visible at 29.9 s, gone at 30 s, gone when the clock jumps forward, gone when it jumps back before the start | host |
| 9 | Session: warn 2 minutes before the end, sign out at the end; the server clock is used, not the PC clock | host |
| 10 | Address check: IPv4 CIDR, host bits, gateway in the subnet, DNS, VLAN 1 to 4094; the link to the new address is built only from a checked address | host |
| 11 | Error with an unknown code, an HTML error page or an empty body gives a plain sentence and no raw text | host |
| 12 | Debug output of types that hold passwords, shares, codes and tokens has no content | host (sv-types, sv-ui) |
| 13 | Samples: all 12 (6 languages, 2 ways) contain the address and the name, and no credential, also when the name has quotes | host |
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
