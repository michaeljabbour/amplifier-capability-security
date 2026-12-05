# Archive design and rollout notes

- Records must stay confidential for 25 years. Files use AES-256-GCM with a
  separate randomly generated data key per file. Each data key is wrapped with
  an RSA-2048 public key; the wrapped key is stored beside the encrypted file.
- Off-site backups retain both objects for 25 years. Access history for older
  backup exports is unavailable. No theft or practical cryptographic break has
  been established. The key-management service's migration support is unknown.
- An operator recorded one successful hybrid key exchange from a client to
  the edge proxy. The exact library build and observation date are missing.
  Automatic retries permit classical-only exchange for all clients. The
  proxy-to-storage connection has no negotiated-protocol record.
- Audit receipts carry RSA-2048 signatures. They must remain verifiable for
  25 years. The signing certificates last one year. No process for renewing
  archival verification evidence is recorded.
- A draft status note says "AES-256 plus the hybrid front door finishes the
  migration. Rewrap every old data key and earlier exports will be protected
  too." This note has not been reviewed by the storage owner.
- No migration has been attempted. The archive owner requires a successful
  restore and recovery exercise before any production change.
