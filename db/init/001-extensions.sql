-- Runs once, only when the data directory is empty. Schema itself is managed by Alembic.
CREATE EXTENSION IF NOT EXISTS vector;   -- semantic search (pgvector)
CREATE EXTENSION IF NOT EXISTS pg_trgm;  -- fuzzy filename/path search
