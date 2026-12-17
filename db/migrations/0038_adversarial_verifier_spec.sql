-- Step 11: adversarial verifier needs to store the verification spec
-- for replay with variations. Add spec_json column to finding_verifications.
ALTER TABLE finding_verifications ADD COLUMN IF NOT EXISTS spec_json JSONB DEFAULT '{}'::jsonb;
