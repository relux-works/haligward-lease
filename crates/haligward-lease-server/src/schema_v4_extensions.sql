
CREATE TABLE pool_policies (
  tag TEXT PRIMARY KEY COLLATE BINARY REFERENCES pools(tag),
  max_lease_ns INTEGER NOT NULL CHECK(max_lease_ns>0),
  max_total_lease_ns INTEGER NOT NULL CHECK(max_total_lease_ns>=max_lease_ns),
  max_wait_ns INTEGER NOT NULL CHECK(max_wait_ns>0),
  priority INTEGER NOT NULL CHECK(priority>=0),
  max_active INTEGER CHECK(max_active IS NULL OR max_active>=1),
  default_webhook_url TEXT,
  default_sanctuary_supervisor TEXT,
  default_callback_name TEXT,
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE lease_hooks (
  request_id TEXT PRIMARY KEY COLLATE BINARY REFERENCES requests(request_id),
  webhook_url TEXT,
  sanctuary_holder TEXT,
  sanctuary_supervisor TEXT,
  callback_name TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE eviction_deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  lease_id TEXT NOT NULL REFERENCES leases(id),
  request_id TEXT NOT NULL REFERENCES requests(request_id),
  trigger TEXT NOT NULL CHECK(trigger IN ('expiry','eviction')),
  channel TEXT NOT NULL CHECK(channel IN ('webhook','sanctuary_holder','sanctuary_supervisor','callback')),
  target TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','delivered','failed')),
  attempts INTEGER NOT NULL CHECK(attempts>=0),
  last_error_code TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX eviction_deliveries_lease_id ON eviction_deliveries(lease_id);
CREATE TABLE rbac_grants (
  subject TEXT NOT NULL COLLATE BINARY,
  role TEXT NOT NULL CHECK(role IN ('admin','consumer','watcher')),
  scope TEXT NOT NULL COLLATE BINARY,
  granted_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (subject, role, scope)
);
