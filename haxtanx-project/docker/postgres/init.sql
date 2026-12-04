-- Haxtanx V2 PostgreSQL initialization script
-- Enables cryptographic UUID/hash helpers required by later phases.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
