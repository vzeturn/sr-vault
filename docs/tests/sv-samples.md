# Test cases: "Use in code" (sv-samples, its route and its part of the page)

Written before the code. The samples are text made from names: the kind of the secret, the names of its fields, its
name and the address of the vault. A value never takes part.

## Text of a sample (crates/sv-samples/src/tests.rs)
- G1 Ten languages, both ways, every kind of secret: a sample comes out, or a fixed reason why none can.
- G2 No value and no password of the application is in the text.
- G3 A secret name or field name with quotes, line ends, substitutions, comment ends: refused, or it stays text in
  every language. An address that is not an address of a vault: refused.
- G4 An engine that does not fit the kind of secret: refused.

## The route (crates/sv-server/tests/it/use_in_code.rs)
- U1 Ten languages for a login: the text holds the secret name and the configured address and no value.
- U2 A person with no right on the secret, a machine token and nobody signed in: refused, and no name in the answer.
- U3 A person who may only see it (View) gets the sample; reading it records no value read.
- U4 Unknown or missing language, way or engine: refused, nothing is guessed.
- U5 A deleted secret and an id that is not there: refused.
- U6 The address comes from the configuration, never from the Host header of the request.
- U7 A port other than 443 is in the address.
- U8 A secret with rotation: the sample reads again after a refused sign-in, and its engine comes from the rotation.
- U9 A certificate as a connection string and other things that cannot be written: a fixed reason, not an error.

## The page (crates/sv-ui)
- P1 The part is on: the tab "Use in code" stands at every secret.
- P4 Who manages the secret creates an identity for one application there, with a right to exactly this secret.
  If the right cannot be given, the identity goes away again; if that fails too, the page names it.
- P4a (attack) That right opens no secret below the name, made before or after the right, by REST and by AWS. A right
  on the folder with the same name does. A mark at another place of a folder is refused.
- P4b (attack) Who manages one secret cannot give a right on the folder with its name.
- P5a A call with a wrong AWS key, or from a wrong address, shows at the secret of that application and at no other.
- P5 The page shows the sign-in, the read, or the refusal of that application with what to do about it.
- P6 (attack) Without `manage` on the secret nobody sees its readers, their addresses or their refusals; an
  application of another secret does not appear.
- P2 Every reason and every note that sv-samples can give has a sentence in both languages.
- P3 The address of the call holds only fixed words and the id.

## The samples run for real (crates/sv-samples/examples/harness, CI job "samples")
- H1 Ten languages against real SQL Server, PostgreSQL and MySQL, before and after the password was changed.
- H2 The test server answers as the real one does: paths and names of the sign-in and of the read of a secret
  (crates/sv-server/tests/it/use_in_code.rs).
