# AGENTS.md

## Language

- All commit messages, documentation and code comments must be written in English.
- Command line output, TUI text and log lines are plain English.

## Git

- Use the imperative mood and keep the subject line concise (ideally under 50 characters).
- Follow the `type: subject` form (`feat:`, `fix:`, `ci:`, `docs:`, `test:`, `chore:`).

## Code

- Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` before committing.
- `unsafe` is only allowed in `src/sys.rs` and `src/runner/ossl.rs`.
- The runner process must never gain access to the database, password hashes, the TLS private key or the TUN descriptor.
- The program must not change system configuration beyond its own TUN device.

## Testing

- Changes to the protocol, IPC or privilege handling must pass `tests/e2e.sh` with a real OpenConnect client.
- Compatibility with the closed-source Cisco clients is tested manually by the maintainer.
  Do not attempt it and do not claim it.
