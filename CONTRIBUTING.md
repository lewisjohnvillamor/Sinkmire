# Contributing to Sinkmire

Thanks for helping. Sinkmire is small on purpose, so a few rules keep it that way.

## Reporting bugs and asking questions

Open a [GitHub issue](https://github.com/lewisjohnvillamor/sinkmire/issues). Include the Sinkmire version (`sinkmire --version`), your mode and profile, what you expected and what happened. Remove secrets and real IP addresses from logs first.

**Security problems** (including a reliable way to tell the decoys from a real app) go through private reporting instead: see [SECURITY.md](SECURITY.md).

## Sending changes

1. Fork, create a branch, make the change.
2. Run the checks below. CI runs the same ones on every pull request.
3. Open a pull request that says what the change does and why.

```bash
cargo test --release
cargo clippy --release --all-targets -- -D warnings
```

## Rules for code

- **No dependencies.** `Cargo.toml` has an empty `[dependencies]` section and CI fails if that changes. If something needs a library, open an issue to discuss it first.
- **New behaviour comes with tests.** Add unit tests next to the code (`#[cfg(test)]`) for any new detection rule, decoy, config option or parser path. A new attack signature needs a test that it fires and a test that ordinary traffic does not trigger it.
- **No warnings.** The code must build and pass clippy with warnings treated as errors.
- **Fail open.** A change must not make a Sinkmire failure take the protected site down.
- **Nothing that runs on the attacker's side.** Decoys are inert text. No payloads, no hack-back, no real third-party data.
- **Bounded resources.** Anything an attacker can trigger repeatedly (memory, disk, alerts, connections) needs a cap.

## Licence

By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
