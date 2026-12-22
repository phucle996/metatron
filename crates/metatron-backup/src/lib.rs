pub mod archive;
pub mod chunk;
pub mod s3;

#[cfg(test)]
mod tests;

pub use archive::{
    ARCHIVE_MAGIC, ARCHIVE_VERSION, BackupSummary, assemble_archive, parse_archive,
    read_local_backup, write_local_backup,
};
pub use chunk::{
    BackupChunk, BackupChunkConfig, DEFAULT_CHUNK_SIZE_BYTES, DEFAULT_CHUNK_TIMEOUT_MS,
    DEFAULT_ZSTD_LEVEL, MAX_CHUNK_RAW_BYTES, build_core_chunks, decode_chunk_items,
};
pub use s3::{
    S3Config, SignedS3Headers, backup_to_s3, get_object, put_object, restore_from_s3,
    sign_s3_request,
};
