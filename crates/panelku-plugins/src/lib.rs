pub mod advanced;
pub mod alerts;
pub mod loader;
pub mod modules_extra;
pub mod notifications;
pub mod playbooks;
pub mod plugin_ops;
pub mod plugins;
pub mod router;
pub mod settings;

pub use loader::{load_plugin_manifests, PluginManifest};
pub use router::{plugins_router, PluginsCtx};
