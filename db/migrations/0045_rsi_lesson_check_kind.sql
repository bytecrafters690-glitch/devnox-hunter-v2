-- Step 16: postmortem learner writes 'check' lessons (classes that reproduced).
-- Extend the kind CHECK additively — all prior kinds remain valid.
ALTER TABLE rsi_lessons DROP CONSTRAINT IF EXISTS rsi_lessons_kind_check;
ALTER TABLE rsi_lessons ADD CONSTRAINT rsi_lessons_kind_check
    CHECK (kind IN ('positive','negative','caution','check'));
