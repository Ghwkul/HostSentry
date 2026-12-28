ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS enrollment_token_id UUID REFERENCES enrollment_tokens(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_assets_enroll_token ON assets (enrollment_token_id);
