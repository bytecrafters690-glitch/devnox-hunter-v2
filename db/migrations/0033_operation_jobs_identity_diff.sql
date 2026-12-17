-- Step 7: identity_diff joins the dashboard operation kinds. The kind CHECK
-- from 0011 is replaced (drop + re-add with the extended list); rows are
-- untouched. Additive in effect: every previously valid kind stays valid.
ALTER TABLE operation_jobs DROP CONSTRAINT IF EXISTS operation_jobs_kind_check;
ALTER TABLE operation_jobs
    ADD CONSTRAINT operation_jobs_kind_check
    CHECK (kind IN ('verify_finding','secret_scan','dependency_scan','http_sequence','identity_diff'));
