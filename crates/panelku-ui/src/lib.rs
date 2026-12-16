pub mod pages;
pub mod realtime;

pub use pages::{ui_router, CspNonce, UiCtx};
pub use realtime::init_socketio;
