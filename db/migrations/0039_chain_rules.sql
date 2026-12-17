-- Step 12: chain_rules table for vulnerability chaining (SSRF+metadata→creds, etc.)
CREATE TABLE IF NOT EXISTS chain_rules (
    id BIGSERIAL PRIMARY KEY,
    class_a TEXT NOT NULL,
    class_b TEXT NOT NULL,
    impact TEXT NOT NULL,
    requires JSONB NOT NULL DEFAULT '[]',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_chain_rules_class_a ON chain_rules(class_a);
CREATE INDEX idx_chain_rules_class_b ON chain_rules(class_b);
