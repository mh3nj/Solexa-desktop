# Architecture

SOLEXA is a Cargo workspace with two crates and one frontend binding:

| Layer | Path | Responsibility |
| --- | --- | --- |
| Core library | `crates/solexa-core` | Domain model, investigation engine, storage, security, themes |
| Desktop shell | `src-tauri` | Tauri v2 window, tray, startup modes, IPC commands |
| Frontend binding | `frontend/tauriBridge.ts` | Typed IPC client for the React workspace bundled in `dist/` |

The shell holds no domain rules. Each IPC command locks the engine, calls a method on `SolexaEngine` and returns serialized data.

## Core modules

| Module | Role |
| --- | --- |
| `engine.rs` | `SolexaEngine`: owns the persisted store, the SQLite store and the job orchestrator. All state changes go through it. |
| `models.rs` | Serde data types for investigations, sources, findings, policy rules, jobs, audit entries, geo graphs, AI providers and sync bundles. |
| `storage.rs` | `SqliteStore`: schema migrations, store snapshots, jobs, reasoning records and the hash-chained audit log. |
| `policy.rs` | Evaluates a source target against the policy rules with `allow`, `flag` and `block` actions. |
| `research.rs` | Local file and HTTP research providers. Turns acquired artifacts into evidence sources with SHA-256 hashes. |
| `intelligence.rs` | Investigation plans, evidence analysis, adversarial review and a local HTTP inference provider. |
| `providers.rs` | AI provider probing, chat requests and the tool-calling agent loop. Supports OpenAI-compatible endpoints (including Azure OpenAI), Anthropic and Gemini formats. |
| `ai_tools.rs` | Workspace file tools and web search adapters for SearxNG, Tavily, Brave and Serper. |
| `extensions.rs` | Manifest validation and sandboxed subprocess execution with a cleared environment and a hard timeout. |
| `security.rs` | SHA-256 helpers, SSRF URL guard, workspace path confinement, untrusted content isolation, secret reference lookup. |
| `themes.rs` | 35 built-in themes (SOLEXA Graphite and 34 mh3nj themes), theme JSON parsing, contrast checks. |
| `settings.rs` | Startup mode state machine: `Off`, `App` or `Tray`. Only one mode is active at a time. |
| `runtime.rs` | System resource probe and `JobOrchestrator` for queued pipeline stages. |
| `eval.rs` | Runs the evaluation suite that feeds `EvaluationRun` records. |

## Data flow

1. `create_investigation` validates the input and stores a new investigation with stage 00.
2. Evidence comes from `ingest_local_file` or from `ingest_web_url` after the SSRF guard accepts the URL. Each source keeps its SHA-256 hash, origin type and metadata.
3. `run_deterministic_analysis` runs the local pipeline and records findings, contradictions and reasoning records. No AI model is required for this path.
4. `advance_pipeline_stage` moves an investigation through the stages: Baseline Local, Geo-Search and Metadata, Deep Markdown and Size Diff, Vision and Screenshots.
5. `get_reality_diff` and `get_earth_graph` compute the divergence report and the geo graph used by the workspace views.
6. `build_proof_bundle` creates a proof bundle from the investigation, the reality diff and the policy rules. `verify_proof_bundle` checks a bundle from raw JSON.
7. Every state change writes an audit entry. `verify_audit_chain` recomputes the SHA-256 chain.

## Persistence

`SolexaEngine::open` resolves the store path, replaces the file extension with `.db` and opens a SQLite database in WAL mode. Schema migrations run on open.

- The full `PersistedStore` is saved as a snapshot in the `kv_state` table.
- Audit entries form a hash chain that starts from a zero hash.
- A legacy `solexa-store.json` is read once when the database has no snapshot yet.

Inside the desktop shell the path is the Tauri app data folder for `ai.solexa.desktop`.

## Desktop shell

`src-tauri/src/main.rs` registers 48 commands. They cover:

- Investigations, lifecycle stages, evidence intake and deterministic analysis
- Policy rules, dry runs, extensions and provider probes
- Jobs, evaluation runs, audit chain checks and sync bundles
- AI provider CRUD, chat, agent runs and folder picking
- Themes, language and startup settings
- Earth graph, reality diff, counterfactual simulation, adversarial jury and proof bundles

Shell behavior:

- The tray icon is drawn at run time as a 32x32 RGBA silhouette tinted with the active theme accent. It is redrawn when the theme changes.
- `Run at startup` and `Run at startup in tray` map to `StartupMode::App` and `StartupMode::Tray`. Enabling one disables the other. Both call `tauri-plugin-autostart` with the `--autostart` flag.
- When the app starts through `--autostart` in tray mode, the main window stays hidden.
- `Close to tray` intercepts `CloseRequested` and hides the window instead of closing it.

## Security model

The controls live in `security.rs` and are described in [SECURITY.md](../SECURITY.md). In short: outbound URLs are validated against SSRF rules, file tools stay inside the selected workspace, external text is wrapped as data with provenance markers before it reaches a prompt, and extensions run as confined subprocesses.

## Theming

Themes carry eight tokens: background, panels, borders, text, secondary text, accent, success and danger. `parse_theme_json` accepts the SOLEXA token format and VS Code theme JSON. The active theme is part of the persisted store and is pushed to the tray icon after `apply_theme`, `upsert_custom_theme` and `delete_custom_theme`.
