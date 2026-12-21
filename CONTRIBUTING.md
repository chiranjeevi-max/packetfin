# Contributing to Packetfin

Thanks for helping. This guide covers setup, the checks a change must pass, and the rules for commits and pull requests. For anything bigger than a small fix, open an issue first so we can agree on the approach.

## Setup

Install the prerequisites listed in the [README](README.md#prerequisites), then:

```bash
git clone https://github.com/chiranjeevi-max/packetfin.git
cd packetfin
cargo test --workspace
```

## Checks

Run the full check before you open a pull request:

```bash
tools/check
```

It runs `cargo fmt`, Clippy with warnings denied, the workspace tests, `cargo deny`, and build checks for the Linux and Windows targets. CI runs the same steps.

Two more scripts help when you change parsers or memory handling:

- `tools/fuzz [minutes]` runs every fuzz target for the given number of minutes. It needs a nightly toolchain and cargo-fuzz, and prints the install commands if they're missing.
- `tools/checklinux` runs the tests in a Linux container. It needs Docker.
- `tools/windows-imports NPCAP_SDK_DIR` cross-builds the Windows executable in a container and checks that it imports only the DLLs in `tools/windows-imports.allow`. It needs Docker and an unpacked Npcap SDK. The first run downloads the Rust toolchain and, through cargo-xwin, the MSVC CRT and Windows SDK libraries, which means accepting Microsoft's license for them; everything is cached in Docker volumes named `packetfin-xwin-*`.

## Code rules

- Write decoders from the published specifications (RFCs, IEEE standards and IANA registries). Where a comment explains a decision, cite the section. Write your own code, comments and tables; don't copy them from other packet analyzers.
- Only `crates/packetfin-pcap` may use `unsafe`. Everywhere else, Clippy denies `unwrap`, `expect`, `panic!` and slice indexing, so read bytes with checked accessors. An exception needs `#[expect(lint, reason = "...")]` and a maintainer's agreement in review.
- Keep state that lives across packets in the state store in `crates/packetfin-core/src/state`, so the memory budget covers it.
- Keep comments short, and use them to explain why the code does something.

## Tests

- Test captures are built by functions in [`fixtures.rs`](crates/packetfin-testkit/src/fixtures.rs); recorded traffic is never committed. Each protocol family needs normal, truncated, malformed and padded frames. After you add or change a builder, write the capture files with:

  ```bash
  cargo run -p packetfin-testkit --bin gen-fixtures
  ```

- The files in `tests/golden/` hold the expected output of each test case and are never edited by hand. If your change needs new or updated expected output, say so in the pull request and a maintainer will regenerate it.
- Where Packetfin deliberately differs from a stored expected output, because a protocol specification or registry contradicts it or because a reviewed decision settles behaviour no specification covers, the reviewed output goes under [`tests/conformance/`](tests/conformance) with its basis and wire evidence, and the original file stays intact.
- Each test case declares its test suite where it is registered in [`fixtures.rs`](crates/packetfin-testkit/src/fixtures.rs); the [`Suite`](crates/packetfin-testkit/src/golden.rs) variant decides how the case is compared and normalized. The tests fail for a declared suite that no test compares and for an expected-output file that no case produces.
- `crates/packetfin/tests/reference/fields.tsv` is the expected `packetfin -G fields` output. When you add a field, add its row at the same position as in the field registry.
- A new parser needs a fuzz target in `fuzz/fuzz_targets/`, with seed inputs in the target's own input format, and must run for at least five minutes without findings. Every crash becomes a regression test.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org):

```text
<type>(<scope>): <short description>
```

- **Type:** one of `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci` or `chore`.
- **Scope:** the area you changed, such as `dns`, `tls`, `cli` or `filter`. Leave it out for changes that span the project.
- **Subject:** at most 50 characters, in the imperative mood ("add", not "added" or "adds"), all lowercase, with no period at the end.
- **Body:** only for significant changes. Leave a blank line after the subject, wrap lines at 72 characters, explain why rather than what, and use bullet points for several changes.
- **Co-authors.** Give each co-author a `Co-authored-by: Name <email>` trailer using the address they choose.

For example:

```text
fix(dns): reject compression loops

- a name whose pointer leads back to itself made the decoder walk
  the same labels until it reached the length limit

Signed-off-by: Jane Doe <jane@example.com>
```

`tools/lint-commit FILE` checks a message against these rules. CI runs it on every pull request.

## Sign-off

Packetfin uses the [Developer Certificate of Origin](https://developercertificate.org) (DCO). By signing off, you certify that you wrote the change or have the right to submit it under the project's license. Sign off each commit with:

```bash
git commit -s
```

A DCO check runs on every pull request. To sign off commits you already made, run `git rebase --signoff main` and force-push your branch.

## Pull requests

- Keep each pull request to one change, and each commit to one logical step.
- Describe what the change does and why, and link the issue it addresses.
- Disclose AI assistance in the pull request body. Explain what it helped with and how you verified that work.
- Make sure CI passes.

## Bug reports

Use the bug report form on the issue tracker. Include the version (`packetfin -v`), your operating system, the exact command and its output. Attach a capture only if it contains nothing private.

For a security issue, follow [SECURITY.md](SECURITY.md) instead.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
