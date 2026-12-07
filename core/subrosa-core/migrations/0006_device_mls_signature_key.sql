-- Stable per-device MLS (ML-DSA-87) signature public key, committed to in DeviceCert v3.
ALTER TABLE local_device ADD COLUMN mls_signature_pubkey BLOB;
