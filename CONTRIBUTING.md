# Contributing

Thanks for your interest in SOLEXA. This guide covers the local setup and the checks a pull request must pass.

## Requirements

- Rust stable toolchain (edition 2021)
- Tauri CLI 2: `cargo install tauri-cli --version "^2"`
- WebView2 runtime on Windows (preinstalled on Windows 10 and 11)
- Node.js 20 or newer only when you rebuild the frontend

## Setup

```bash
git clone <repository-url>
cd solexa
cargo test --workspace
```

The bundled frontend in `dist/` is committed so the desktop shell builds without a Node step.

## Checks before a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

Keep new code free of compiler and Clippy warnings.

## Project layout

| Path | Contents |
| --- | --- |
| `crates/solexa-core` | Domain logic, storage, security, research, AI providers, themes |
| `src-tauri` | Tauri v2 shell, tray, startup modes, IPC commands |
| `frontend` | Typed IPC client for the React workspace |
| `dist` | Built frontend assets loaded by the shell |
| `docs` | Architecture notes and screenshots |

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before you change an engine method or an IPC command.

## Code guidelines

- Keep IPC commands thin. Domain rules belong in `solexa-core`.
- Return typed errors through `CoreError` and map them to strings at the command boundary.
- Add a unit test in the relevant module when you change engine behavior.
- Use SHA-256 helpers from `security.rs` for provenance data.
- Do not commit runtime data such as `.db` files, store snapshots or API keys.

## Commits and pull requests

- Write short commit messages in the imperative mood, for example `Add proof bundle verification test`.
- Use the prefixes `feat:`, `fix:`, `docs:`, `refactor:`, `test:` or `chore:`.
- One logical change per pull request.
- Fill in the pull request template, including the verification checklist.

## Reporting security issues

Follow [SECURITY.md](SECURITY.md). Do not open a public issue for a vulnerability.
