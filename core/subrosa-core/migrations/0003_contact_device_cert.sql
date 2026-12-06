-- =============================================================================
-- Subrosa Encrypted SQLCipher Schema (Migration 0003)
-- Store signed `DeviceCert` bytes on remote contact devices for full-mesh
-- serverless 3+ person group propagation & verification.
-- =============================================================================

ALTER TABLE contact_devices ADD COLUMN device_cert_bytes BLOB;
