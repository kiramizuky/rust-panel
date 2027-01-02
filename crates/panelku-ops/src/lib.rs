pub mod cron;
pub mod filemanager;
pub mod monitor;
pub mod observability;
pub mod router;
pub mod system;
pub mod terminal;

pub use router::{ops_router, OpsCtx};
