# SOLEXA

Local-first investigation workspace for evidence-driven research, built with Rust, Tauri v2 and React.

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-stable-000000?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Tauri](https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white)](https://tauri.app)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-blue.svg)](LICENSE)

SOLEXA is a desktop application for structured investigations. You create an investigation, add evidence you already have (local files or approved URLs), hash it with SHA-256 and run a deterministic analysis pipeline that needs no AI model. All state stays on your machine. Network access happens only through the actions you start, such as a configured AI provider, a web search or an approved URL fetch.

![SOLEXA workspace overview](docs/screenshots/01-workspace-overview.png)

## Screenshots

| Create investigation | Settings |
| --- | --- |
| ![Create investigation dialog](docs/screenshots/02-create-investigation.png) | ![General settings and tray options](docs/screenshots/03-settings.png) |

![Theme Studio](docs/screenshots/04-theme-studio.png)

The screenshots were captured from the bundled frontend (`dist/`) served on a local port at 1440x900, which runs in browser preview mode. The packaged desktop app shows the same workspace inside the Tauri window.

## Capabilities

- Evidence intake for local files and web URLs, with SHA-256 provenance, origin type and metadata for each source.
- Deterministic analysis pipeline with four stages and explicit stage status, so findings can exist without any AI provider.
- Source policy rules with `allow`, `flag` and `block` actions, plus dry-run simulation before a rule is saved.
- Findings with confidence and epistemic category, contradictions, corroboration, adversarial jury and counterfactual simulation over the reality diff.
- Hash-chained audit log, verifiable proof bundles exported as JSON and sync bundles for moving work between machines.
- Investigation views: 3D Earth graph, divergence reactor, 4D time scrubber and report panel.
- Theme Studio with 35 built-in themes, custom themes, token editing, contrast checks and JSON import and export. The tray icon follows the active accent color.
- Desktop integration: three startup states (off, app, tray), close to tray, tray menu and eight interface languages.
- Optional AI providers: OpenAI-compatible endpoints (including Azure OpenAI), Anthropic, Gemini and local endpoints, plus web search through SearxNG, Tavily, Brave or Serper.

## Repository structure

```text
.
├── .github/
│   ├── ISSUE_TEMPLATE/          # Bug report, feature request, contact links
│   ├── workflows/ci.yml         # Format, lint, test and build on Windows
│   ├── workflows/release.yml    # Windows, Linux and macOS release packages
│   ├── dependabot.yml           # Weekly Cargo and Actions updates
│   └── PULL_REQUEST_TEMPLATE.md
├── crates/
│   └── solexa-core/             # Core library: models, engine, storage, security, themes
├── docs/
│   ├── ARCHITECTURE.md          # Layers, modules, data flow, persistence
│   └── screenshots/             # Screenshots used in this README
├── frontend/
│   ├── README.md
│   └── tauriBridge.ts           # Typed IPC client for the React workspace
├── src-tauri/                   # Tauri v2 desktop shell: tray, startup modes, IPC commands
├── dist/                        # Built frontend assets loaded by the shell
├── Cargo.toml                   # Cargo workspace
├── Cargo.lock
├── .editorconfig
├── .gitattributes
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── SECURITY.md
└── README.md
```

`dist/` is committed on purpose. `src-tauri/tauri.conf.json` loads it through `"frontendDist": "../dist"`, so the shell builds without a Node step.

## Getting started

Prerequisites:

- Rust stable toolchain (edition 2021)
- Tauri CLI 2: `cargo install tauri-cli --version "^2"`
- WebView2 runtime on Windows (preinstalled on Windows 10 and 11)
- Node.js 20 or newer only when you rebuild the frontend

Checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

Build the app:

```bash
cargo tauri build
```

The command builds the bundle targets configured for the current platform. On Windows, it writes MSI and NSIS installers to `target/release/bundle/`. The release workflow builds Windows MSI/NSIS, Linux AppImage/DEB/RPM, and macOS DMG/app bundles.

Run from source:

```bash
cargo tauri dev
```

`cargo tauri dev` expects the frontend dev server on `http://localhost:3000`, as set in `build.devUrl`. To run the desktop shell against the bundled `dist/` folder, use `cargo tauri build --debug`.

Preview the bundled interface in a browser without the shell:

```bash
python -m http.server 4756 --bind 127.0.0.1 --directory dist
```

Then open `http://127.0.0.1:4756/`. Without the desktop shell the UI runs in browser preview mode: Tauri calls return `null` and state is not saved.

## Local data

SOLEXA stores its state in the app data folder for `ai.solexa.desktop`:

| Platform | Location |
| --- | --- |
| Windows | `%APPDATA%\ai.solexa.desktop\` |
| macOS | `~/Library/Application Support/ai.solexa.desktop/` |
| Linux | `~/.local/share/ai.solexa.desktop/` |

The main file is `solexa.db`, a SQLite database in WAL mode. It holds the store snapshot, jobs, reasoning records and the hash-chained audit log. A legacy `solexa-store.json` is imported once when the database is empty.

Provider settings, including API keys entered in the provider form, are saved in the local store. Treat this folder as sensitive. Secret references of the form `env:VAR_NAME` are resolved at run time instead.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): layers, core modules, data flow, persistence and the IPC surface
- [Contributing](CONTRIBUTING.md): development setup, checks and commit conventions
- [Security policy](SECURITY.md): reporting a vulnerability and the controls in `solexa-core`

Run **Release desktop app** from the Actions tab on `main` to package the current source against the latest existing tag. The workflow does not move or recreate the tag.

## License

Licensed under the PolyForm Noncommercial License 1.0.0. See [LICENSE](LICENSE).
