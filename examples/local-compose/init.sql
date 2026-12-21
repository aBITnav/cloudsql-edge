-- Local development & integration-test schema with pgvector + strict Row-Level Security (RLS)
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  ssn TEXT NOT NULL DEFAULT '000-00-0000',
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

INSERT INTO users (tenant_id, email, name, ssn, active, role) VALUES
  ('acme', 'alice@acme.example', 'Alice Chen', '111-11-1111', true, 'admin'),
  ('acme', 'bob@acme.example', 'Bob Patel', '222-22-2222', true, 'developer'),
  ('globex', 'carol@globex.example', 'Carol Gomez', '333-33-3333', true, 'viewer')
ON CONFLICT (email) DO NOTHING;

INSERT INTO documents (tenant_id, category, content, embedding) VALUES
  ('acme', 'billing', 'Acme invoice refund policy allows 30-day refunds.', '[0.9,0.1,0.0]'),
  ('acme', 'security', 'Acme enforces Cloud SQL IAM auth and Private IP.', '[0.1,0.9,0.0]'),
  ('globex', 'billing', 'Globex confidential pricing sheet and refund policy.', '[0.95,0.05,0.0]');

-- Create a least-privilege application role (NOSUPERUSER, NOBYPASSRLS) so PostgreSQL enforces RLS.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edge_app') THEN
    CREATE ROLE edge_app LOGIN PASSWORD 'edgeapppassword' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO edge_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE users, documents TO edge_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO edge_app;

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS users_tenant_isolation ON users;
CREATE POLICY users_tenant_isolation ON users
  USING (tenant_id = current_setting('app.current_tenant', true))
  WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

DROP POLICY IF EXISTS docs_tenant_isolation ON documents;
CREATE POLICY docs_tenant_isolation ON documents
  USING (tenant_id = current_setting('app.current_tenant', true))
  WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
