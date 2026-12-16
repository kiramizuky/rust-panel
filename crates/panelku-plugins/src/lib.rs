pub mod advanced;
pub mod alerts;
pub mod loader;
pub mod notifications;
pub mod plugins;
pub mod router;
pub mod settings;

pub use loader::{load_plugin_manifests, PluginManifest};
pub use router::{plugins_router, PluginsCtx};
