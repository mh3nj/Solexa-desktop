use solexa_core::SolexaEngine;
use std::sync::Mutex;

pub struct AppState {
    pub engine: Mutex<SolexaEngine>,
}

impl AppState {
    pub fn new(engine: SolexaEngine) -> Self {
        Self {
            engine: Mutex::new(engine),
        }
    }
}
