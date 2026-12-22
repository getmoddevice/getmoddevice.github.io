CREATE TABLE IF NOT EXISTS content_records (
  id TEXT PRIMARY KEY,
  collection TEXT NOT NULL CHECK (
    collection IN ('projects', 'services', 'posts', 'faqs', 'site_settings')
  ),
  slug TEXT NOT NULL,
  title TEXT NOT NULL,
  data_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft', 'published', 'archived')),
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(collection, slug)
);

CREATE INDEX IF NOT EXISTS idx_content_collection_status
ON content_records(collection, status);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  collection TEXT,
  record_id TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_created
ON admin_audit_logs(created_at);
