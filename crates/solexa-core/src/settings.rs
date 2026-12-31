use serde::{Deserialize, Serialize};

/// Desktop-only startup mode.
/// Enforces mutual exclusion between:
/// 1. Run at startup (`App`)
/// 2. Run at startup in tray (`Tray`)
/// Only one can be active, or neither (`Off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StartupMode {
    #[default]
    Off,
    App,
    Tray,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopSettings {
    pub startup_mode: StartupMode,
    pub close_to_tray: bool,
    pub language: String,
    pub active_theme_id: String,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            startup_mode: StartupMode::Off,
            close_to_tray: true,
            language: "en".to_string(),
            active_theme_id: "solexa-graphite".to_string(),
        }
    }
}

/// Toggle option 1 ("Run at startup"). Turning it on disables option 2 ("Tray").
pub fn toggle_run_at_startup(current: StartupMode) -> StartupMode {
    match current {
        StartupMode::App => StartupMode::Off,
        StartupMode::Off | StartupMode::Tray => StartupMode::App,
    }
}

/// Toggle option 2 ("Run at startup in tray"). Turning it on disables option 1 ("App").
pub fn toggle_run_at_startup_in_tray(current: StartupMode) -> StartupMode {
    match current {
        StartupMode::Tray => StartupMode::Off,
        StartupMode::Off | StartupMode::App => StartupMode::Tray,
    }
}
