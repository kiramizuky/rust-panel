use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    routing::{delete, get, post},
    Router,
};
use sqlx::SqlitePool;

use panelku_core::{ProcessRunner, ResourceLocks, SecretVault};

use crate::{backup, database, litestream, mongodb, redis};

#[derive(Clone)]
pub struct DataCtx {
    pub db: SqlitePool,
    pub locks: Arc<ResourceLocks>,
    pub processes: ProcessRunner,
    pub vault: Arc<SecretVault>,
    pub storage_dir: PathBuf,
}

pub fn data_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    DataCtx: axum::extract::FromRef<S>,
    panelku_auth::router::AuthCtx: axum::extract::FromRef<S>,
{
    Router::new()
        // Database Explorer & Streaming Dump
        .route(
            "/api/database",
            get(database::list_databases)
                .post(database::create_database)
                .delete(database::drop_database),
        )
        .route("/api/database/environments", get(database::get_status))
        .route("/api/database/status", get(database::get_status))
        .route("/api/database/list", get(database::list_databases))
        .route("/api/database/create", post(database::create_database))
        .route("/api/database/drop", post(database::drop_database))
        .route("/api/database/tables", get(database::list_tables))
        .route("/api/database/schemas", get(database::list_schemas))
        .route("/api/database/table-data", get(database::table_data))
        .route("/api/database/query", post(database::execute_query))
        .route(
            "/api/database/explore",
            get(database::list_tables).post(database::execute_query),
        )
        .route("/api/database/dump", get(database::dump_database))
        .route(
            "/api/database/backup",
            post(database::backup_database_to_file),
        )
        .route("/api/database/backups", get(database::list_backups))
        .route(
            "/api/database/backup/download/{filename}",
            get(database::download_backup_file),
        )
        .route(
            "/api/database/backup/{filename}",
            delete(database::delete_backup_file),
        )
        .route("/api/database/table-info", get(database::table_info))
        .route(
            "/api/database/credentials",
            get(database::get_db_credentials).post(database::save_db_credentials),
        )
        .route("/api/database/credentials/test", post(database::test_db_connection))
        .route("/api/database/credentials/activate", post(database::activate_db_credential))
        .route("/api/database/credentials/{engine}/{id}", delete(database::delete_db_credential))
        .route("/api/database/query-history", get(database::query_history))
        .route("/api/database/query-history/clear", post(database::clear_query_history))
        .route("/api/database/export", post(database::export_table))
        .route("/api/database/import/sql", post(database::import_sql))
        .route("/api/database/import/csv", post(database::import_csv))
        .route("/api/database/query/explain", post(database::explain_query))
        .route("/api/database/row/insert", post(database::insert_row))
        .route("/api/database/row/update", post(database::update_row))
        .route("/api/database/row/delete", post(database::delete_row))
        .route("/api/database/restore", post(database::restore_database_file))
        .route(
            "/api/database/autobackup",
            get(database::get_autobackup).post(database::save_autobackup),
        )
        .route("/api/database/autobackup/run", post(database::run_autobackup_now))
        .route("/api/database/pg-config", get(database::get_pg_config))
        .route("/api/database/pg-config/save", post(database::save_pg_config))
        .route("/api/database/pg-config/enable-remote", post(database::enable_pg_remote))
        .route("/api/database/migrations", get(database::list_migrations))
        .route("/api/database/migrations/run", post(database::run_migration))
        .route("/api/database/migrations/rollback", post(database::rollback_migration))
        // MongoDB
        .route("/api/mongodb/status", get(mongodb::get_status))
        .route("/api/mongodb/server-info", get(mongodb::server_info))
        .route("/api/mongodb/install", post(mongodb::install_mongodb))
        .route("/api/mongodb/service", post(mongodb::service_action))
        .route("/api/mongodb/databases", get(mongodb::list_databases).post(mongodb::create_database))
        .route("/api/mongodb/databases/{db}", delete(mongodb::drop_database))
        .route(
            "/api/mongodb/databases/{db}/collections",
            get(mongodb::list_collections_by_path).post(mongodb::create_collection),
        )
        .route(
            "/api/mongodb/databases/{db}/collections/{col}",
            delete(mongodb::drop_collection),
        )
        .route("/api/mongodb/collections", get(mongodb::list_collections))
        .route("/api/mongodb/users", get(mongodb::list_users).post(mongodb::create_user))
        .route("/api/mongodb/users/{name}", delete(mongodb::drop_user))
        .route("/api/mongodb/query", post(mongodb::run_query))
        .route("/api/mongodb/dump", post(mongodb::dump_database))
        .route("/api/mongodb/restore", post(mongodb::restore_database))
        .route("/api/mongodb/backup", post(mongodb::dump_database))
        // Redis
        .route("/api/redis/status", get(redis::get_status))
        .route("/api/redis/install", post(redis::install_redis))
        .route("/api/redis/service", post(redis::service_action))
        .route("/api/redis/info", get(redis::get_info))
        .route("/api/redis/config", get(redis::get_config).post(redis::save_config))
        .route("/api/redis/keys", get(redis::list_keys))
        .route(
            "/api/redis/keys/{key}",
            get(redis::get_key).delete(redis::delete_key),
        )
        .route("/api/redis/keys/{key}/ttl", post(redis::set_key_ttl))
        .route("/api/redis/flush", post(redis::flush_db))
        .route("/api/redis/flushdb", post(redis::flush_db))
        .route("/api/redis/flushall", post(redis::flush_all))
        .route("/api/redis/bgsave", post(redis::bgsave))
        .route("/api/redis/save", post(redis::save_sync))
        .route("/api/redis/clients", get(redis::get_clients))
        .route("/api/redis/clients/kill", post(redis::kill_client))
        .route("/api/redis/slowlog", get(redis::get_slowlog))
        // Backup & Remote Sync (S3 / Rclone)
        .route(
            "/api/backup",
            get(backup::list_local_backups)
                .post(backup::create_local_backup)
                .delete(backup::delete_local_backup),
        )
        .route("/api/backup/restore", post(backup::restore_local_backup))
        .route("/api/backup/queue/metrics", get(backup::queue_metrics))
        .route("/api/backup/queue/{id}", get(backup::get_queue_job))
        .route("/api/backup/jobs/{id}/run", post(backup::run_backup_job))
        .route("/api/backup/s3", get(backup::get_s3_config).post(backup::save_s3_config))
        .route("/api/backup/s3/backups", get(backup::list_snapshots))
        .route("/api/backup/s3/download", post(backup::s3_download_backup))
        .route("/api/backup/s3/test", post(backup::test_remote))
        .route("/api/backup/remote-backups", get(backup::list_snapshots))
        .route("/api/backup/remote-restore", post(backup::remote_restore_backup))
        .route("/api/backup/rclone", get(backup::get_remote_config))
        .route("/api/backup/rclone/files", get(backup::rclone_list_files))
        .route("/api/backup/rclone/config-path", post(backup::rclone_config_path))
        .route("/api/backup/rclone/config-path/test", post(backup::rclone_test_config_path))
        .route("/api/backup/rclone/install", post(backup::install_rclone))
        .route("/api/backup/rclone/test", post(backup::test_remote))
        .route(
            "/api/backup/jobs",
            get(backup::list_backup_jobs).post(backup::save_backup_job),
        )
        .route("/api/backup/jobs/{id}", delete(backup::delete_backup_job))
        .route(
            "/api/backup/snapshots",
            get(backup::list_snapshots).post(backup::create_snapshot),
        )
        .route("/api/backup/snapshots/{id}", delete(backup::delete_snapshot))
        .route("/api/backup/snapshots/{id}/lock", post(backup::toggle_lock))
        .route("/api/backup/snapshots/{id}/verify", post(backup::verify_snapshot))
        .route("/api/backup/snapshots/{id}/encrypt", post(backup::encrypt_snapshot))
        .route("/api/backup/snapshots/{id}/rollback", post(backup::rollback_snapshot))
        .route(
            "/api/backup/remote",
            get(backup::get_remote_config).post(backup::save_remote_config),
        )
        .route("/api/backup/sync", post(backup::sync_remote))
        .route(
            "/api/backup/incremental/config",
            get(backup::get_incremental_config).post(backup::save_incremental_config),
        )
        .route("/api/backup/incremental/run", post(backup::run_incremental_backup))
        .route("/api/backup/incremental/snapshots", get(backup::list_incremental_snapshots))
        .route("/api/backup/dr-drill", post(backup::run_dr_drill))
        .route("/api/backup/dr-drill/history", get(backup::dr_drill_history))
        .route("/api/backup/verify-all", post(backup::verify_all_backups))
        .route("/api/database/quick-health", get(backup::database_quick_health))
        // Litestream Continuous SQLite HA Replication (Fase v8-6)
        .route("/api/backup/litestream/status", get(litestream::get_status))
        .route("/api/backup/litestream/config", post(litestream::save_config))
        .route(
            "/api/backup/litestream/restore-dry-run",
            post(litestream::restore_dry_run),
        )
}
