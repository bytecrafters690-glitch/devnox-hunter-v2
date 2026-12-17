-- Step 9: vuln_probe joins the dashboard operation kinds. Additive: the kind
-- CHECK is dropped and re-added with the new value; existing rows untouched.
ALTER TABLE operation_jobs DROP CONSTRAINT IF EXISTS operation_jobs_kind_check;
ALTER TABLE operation_jobs
    ADD CONSTRAINT operation_jobs_kind_check
    CHECK (kind IN ('verify_finding','secret_scan','dependency_scan','http_sequence','identity_diff','vuln_probe'));
