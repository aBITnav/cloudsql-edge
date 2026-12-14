-- Local development schema with pgvector + Row-Level Security (RLS)
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT true,
  role TEXT NOT NULL DEFAULT 'member',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS documents (
  id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  category TEXT NOT NULL,
  content TEXT NOT NULL,
  embedding vector(3) NOT NULL,
  fts_tsv tsvector GENERATED ALWAYS AS (to_tsvector('english', content)) STORED
);

INSERT INTO users (tenant_id, email, name, active, role) VALUES
  ('acme', 'alice@acme.example', 'Alice Chen', true, 'admin'),
  ('acme', 'bob@acme.example', 'Bob Patel', true, 'developer'),
  ('globex', 'carol@globex.example', 'Carol Gomez', true, 'viewer')
ON CONFLICT (email) DO NOTHING;

INSERT INTO documents (tenant_id, category, content, embedding) VALUES
  ('acme', 'billing', 'Acme invoice refund policy allows 30-day refunds.', '[0.9,0.1,0.0]'),
  ('acme', 'security', 'Acme enforces Cloud SQL IAM auth and Private IP.', '[0.1,0.9,0.0]'),
  ('globex', 'billing', 'Globex confidential pricing sheet and refund policy.', '[0.95,0.05,0.0]');

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS users_tenant_isolation ON users;
CREATE POLICY users_tenant_isolation ON users
  USING (tenant_id = current_setting('app.current_tenant', true));

DROP POLICY IF EXISTS docs_tenant_isolation ON documents;
CREATE POLICY docs_tenant_isolation ON documents
  USING (tenant_id = current_setting('app.current_tenant', true));
