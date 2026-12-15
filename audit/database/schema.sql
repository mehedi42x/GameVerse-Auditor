-- GameVerse audit history database (SQLite, local/CI artifact only).
-- Never store secrets, tokens, source archives or artifact contents here.
-- Timestamps UTC ISO-8601 text. Severity stored as text + integer mapping
-- info=0 low=1 medium=2 high=3 critical=4 (audit_lib.SEV_INT).
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
INSERT OR IGNORE INTO schema_migrations VALUES (1, datetime('now'));

CREATE TABLE IF NOT EXISTS audit_runs (
  audit_id TEXT PRIMARY KEY, repository TEXT, commit_sha TEXT,
  base_commit_sha TEXT, branch TEXT, pull_request_number INTEGER,
  trigger_type TEXT, audit_mode TEXT CHECK (audit_mode IN
    ('incremental','standard','full','deep','release')),
  started_at TEXT, completed_at TEXT, workflow_run_id TEXT,
  workflow_run_attempt INTEGER, status TEXT CHECK (status IN
    ('queued','running','completed','failed','cancelled','partially_completed')),
  overall_gate_status TEXT, configuration_version TEXT, toolchain_version TEXT,
  source_tree_hash TEXT, report_artifact_reference TEXT);
CREATE TABLE IF NOT EXISTS audit_tools (
  tool_id TEXT PRIMARY KEY, tool_name TEXT, tool_version TEXT,
  source_repository TEXT, license_identifier TEXT, installation_method TEXT,
  checksum TEXT, verified_at TEXT, enabled INTEGER, configuration_hash TEXT);
CREATE TABLE IF NOT EXISTS audit_jobs (
  job_id TEXT PRIMARY KEY, audit_id TEXT REFERENCES audit_runs(audit_id),
  tool_id TEXT, job_name TEXT, job_status TEXT, started_at TEXT,
  completed_at TEXT, exit_code INTEGER, finding_count INTEGER,
  artifact_reference TEXT, error_summary TEXT);
CREATE TABLE IF NOT EXISTS audit_findings (
  finding_id TEXT PRIMARY KEY, audit_id TEXT REFERENCES audit_runs(audit_id),
  analyzer_name TEXT, analyzer_rule_id TEXT, fingerprint TEXT, title TEXT,
  description TEXT, category TEXT, severity TEXT, confidence TEXT, cwe_id TEXT,
  file_path TEXT, start_line INTEGER, end_line INTEGER, commit_sha TEXT,
  status TEXT CHECK (status IN ('new','existing','confirmed','false_positive',
    'accepted_risk','fixed','reopened')),
  first_detected_at TEXT, last_detected_at TEXT, remediation TEXT,
  external_reference TEXT);
CREATE TABLE IF NOT EXISTS finding_history (
  history_id TEXT PRIMARY KEY, finding_id TEXT, previous_status TEXT,
  new_status TEXT, changed_at TEXT, actor TEXT, reason TEXT, audit_id TEXT);
CREATE TABLE IF NOT EXISTS approved_suppressions (
  suppression_id TEXT PRIMARY KEY, fingerprint TEXT, analyzer_name TEXT,
  rule_id TEXT, file_path TEXT, justification TEXT, approved_by TEXT,
  created_at TEXT, expires_at TEXT, review_status TEXT);
CREATE TABLE IF NOT EXISTS audit_gates (
  gate_id TEXT PRIMARY KEY, audit_id TEXT REFERENCES audit_runs(audit_id),
  gate_name TEXT, status TEXT CHECK (status IN
    ('PASS','FAIL','WARNING','NOT_APPLICABLE','INCOMPLETE')),
  blocking INTEGER, failure_count INTEGER, evaluated_at TEXT,
  policy_version TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS dependency_inventory (
  dependency_id TEXT PRIMARY KEY, audit_id TEXT, package_name TEXT,
  package_version TEXT, package_ecosystem TEXT, source_url TEXT,
  license_identifier TEXT, vulnerability_count INTEGER, sbom_component_id TEXT,
  direct_or_transitive TEXT);
CREATE TABLE IF NOT EXISTS benchmark_results (
  benchmark_id TEXT PRIMARY KEY, audit_id TEXT, benchmark_name TEXT,
  platform TEXT, compiler TEXT, compiler_version TEXT, optimization_mode TEXT,
  hardware_profile TEXT, metric_name TEXT, metric_value REAL, unit TEXT,
  baseline_value REAL, regression_percentage REAL, result_status TEXT);
CREATE TABLE IF NOT EXISTS artifact_records (
  artifact_id TEXT PRIMARY KEY, audit_id TEXT, artifact_name TEXT,
  artifact_type TEXT, sha256 TEXT, size_bytes INTEGER, storage_reference TEXT,
  created_at TEXT, expires_at TEXT, verification_status TEXT);
CREATE TABLE IF NOT EXISTS tool_license_records (
  license_record_id TEXT PRIMARY KEY, tool_name TEXT, tool_version TEXT,
  license_identifier TEXT, integration_method TEXT,
  redistribution_required INTEGER, legal_review_status TEXT, notes TEXT,
  checked_at TEXT);
CREATE TABLE IF NOT EXISTS audit_policy_versions (
  policy_version_id TEXT PRIMARY KEY, policy_name TEXT, version TEXT,
  content_hash TEXT, created_at TEXT, approved_by TEXT, change_reason TEXT);
CREATE TABLE IF NOT EXISTS audit_notifications (
  notification_id TEXT PRIMARY KEY, audit_id TEXT, notification_type TEXT,
  recipient_type TEXT, delivery_status TEXT, created_at TEXT, delivered_at TEXT);

CREATE INDEX IF NOT EXISTS idx_runs_repo_commit ON audit_runs(repository, commit_sha);
CREATE INDEX IF NOT EXISTS idx_runs_started ON audit_runs(started_at);
CREATE INDEX IF NOT EXISTS idx_runs_status ON audit_runs(status);
CREATE INDEX IF NOT EXISTS idx_jobs_audit ON audit_jobs(audit_id);
CREATE INDEX IF NOT EXISTS idx_findings_fp ON audit_findings(fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_sev_status ON audit_findings(severity, status);
CREATE INDEX IF NOT EXISTS idx_findings_path ON audit_findings(file_path);
CREATE INDEX IF NOT EXISTS idx_history_finding ON finding_history(finding_id, changed_at);
CREATE INDEX IF NOT EXISTS idx_suppressions_expires ON approved_suppressions(expires_at);
CREATE INDEX IF NOT EXISTS idx_bench_name_platform ON benchmark_results(benchmark_name, platform);
CREATE INDEX IF NOT EXISTS idx_deps_name_version ON dependency_inventory(package_name, package_version);
CREATE INDEX IF NOT EXISTS idx_artifacts_audit ON artifact_records(audit_id);
