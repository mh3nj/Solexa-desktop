# Frontend Binding

`src-tauri/tauri.conf.json` loads the Workspace-first React UI from the root `dist/` folder.

`tauriBridge.ts` is the typed IPC client for that UI. It checks for `window.__TAURI_INTERNALS__` and returns `null` when the page runs outside Tauri, so a browser preview can show the interface without a desktop shell.

Use `desktopIpc` for all desktop calls:

- Investigations and lifecycle transitions
- Evidence ingestion and deterministic analysis
- Policy rules, dry runs and extensions
- AI provider configuration, chat and agent runs
- Audit chain, proof bundles and sync bundles
- Themes, language and startup settings (`toggleRunAtStartup`, `toggleRunAtStartupInTray`, `setCloseToTray`)

The full command list is in `src-tauri/src/main.rs` and in [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).
