# Harness for the samples
Runs every sample of this crate for real: `../examples/harness` in Rust makes the cases, plays the vault (TLS with a CA of its own, REST and the AWS endpoint, made-up secrets), starts the databases, changes the passwords and judges what came out. This folder holds one image and one small driver for each language ([ADR 0002](../../../docs/adr/0002-test-drivers-in-the-language-of-the-sample.md)). Nothing of it is ever shipped.

## Run
From the root of the repository. It needs Docker only, about 6 GB of memory and 25 GB of disk.
```sh
docker build --file crates/sv-samples/harness/Dockerfile --tag sv-samples-harness .
docker run --rm --name sv-samples-harness --volume /var/run/docker.sock:/var/run/docker.sock \
  --volume sv-samples-work:/work sv-samples-harness [--lang go] [--filter mysql]
```
The table comes on the standard output and in `/work/results.md`. The program removes its containers and its network. To remove the rest:
```sh
docker volume rm sv-samples-work
docker rmi $(docker images --quiet 'sv-samples-*')
```

## What a run proves
- The sample is what the UI shows, without a change, and it is formatted, linted or compiled without a warning where the language has a tool for it: rustfmt and clippy, gofmt and go vet, javac -Xlint, tsc strict, nullable C#, shellcheck.
- It signs in to the vault (role and secret id, or an AWS signature that the server checks) and shows the right value or, for a database, the right account. Passwords of accounts hold quotes, backslashes, `;`, `{}`, `$()`, `%41` and a letter that is not ASCII.
- A sample for a rotation runs in one process: read, change the password in the database, connect again. The server counts the reads: kept while it works, read once more after a refusal, and never more than once.
- It fails, and shows nothing, when the certificate of the vault comes from an unknown CA or is for another name, when the certificate of the database is for another name, and when the application has no right.
- What the notes of a sample do not name is not in its environment, so a missing note fails the run.
- The network has no way out.

## Limits
- .NET Framework 4.8 does not run on Linux. The samples are compiled for it against the reference assemblies of Microsoft. The same text is compiled for .NET 8 too and that program runs.
- SQL Server has an image for x64 only. It runs alone, with 3 GB, after the other databases have stopped, and waits until the machine has 4 GB free.

- The clients of MySQL for C# and PowerShell ask the CA of the database for its revocation list. In a run with `--lang` the CA has a list for PowerShell only, so that the C# samples prove that they do without one.

## Drivers
One file for all types of secret of a language. A line `@db,mysql|postgres text` stays only for a case that is a database and one of the two; words: `db api cert ssh fields`, `rot once`, `signs` (signs in to a system itself) or `value` (gives a value back), and the engine. Each call prints `==` and then what it got.
