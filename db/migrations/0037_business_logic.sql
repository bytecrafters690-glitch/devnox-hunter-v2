-- Step 10: Business-logic state machine. Tables for recording business flows
-- extracted from http_sequences, tracking state transitions, and storing
-- mutation suggestions (coupon stacking, cart tamper, checkout bypass, etc.).

-- business_flows: tagged http_sequences with business intent
CREATE TABLE IF NOT EXISTS business_flows (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    http_sequence_id BIGINT NOT NULL REFERENCES http_sequences(id) ON DELETE CASCADE,
    flow_type TEXT NOT NULL, -- cart, checkout, invite, coupon, order, etc.
    description TEXT NOT NULL,
    variables JSONB NOT NULL DEFAULT '{}', -- extracted business variables (cart_id, user_id, etc.)
    state_snapshot JSONB NOT NULL DEFAULT '{}', -- initial state
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- flow_transitions: state changes within a flow
CREATE TABLE IF NOT EXISTS flow_transitions (
    id BIGSERIAL PRIMARY KEY,
    flow_id BIGINT NOT NULL REFERENCES business_flows(id) ON DELETE CASCADE,
    step_index INTEGER NOT NULL, -- which step in the sequence
    from_state JSONB NOT NULL DEFAULT '{}',
    to_state JSONB NOT NULL DEFAULT '{}',
    transition_type TEXT NOT NULL, -- add_item, remove_item, apply_coupon, checkout, etc.
    request_params JSONB NOT NULL DEFAULT '{}', -- the request that caused the transition
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- state_mutations: suggested tamper attacks
CREATE TABLE IF NOT EXISTS state_mutations (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    flow_id BIGINT REFERENCES business_flows(id) ON DELETE SET NULL,
    mutation_type TEXT NOT NULL, -- coupon_stacking, negative_quantity, price_tamper, quantity_tamper, bypass_validation, invite_abuse
    target_state JSONB NOT NULL DEFAULT '{}', -- the tampered state
    request_template JSONB NOT NULL, -- the http_sequence step template with tampered values
    confidence REAL NOT NULL DEFAULT 0.5,
    executed BOOLEAN NOT NULL DEFAULT FALSE,
    result TEXT, -- hit/miss/inconclusive/error
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_business_flows_task ON business_flows(task_id);
CREATE INDEX idx_business_flows_type ON business_flows(flow_type);
CREATE INDEX idx_flow_transitions_flow ON flow_transitions(flow_id);
CREATE INDEX idx_state_mutations_task ON state_mutations(task_id);
CREATE INDEX idx_state_mutations_executed ON state_mutations(executed);
