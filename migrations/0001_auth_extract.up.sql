-- ============================================================================
-- 0001_auth_extract.up.sql
-- Safe, zero-downtime migration to support multi-app auth (store, hr, invoice)
-- while preserving 100% of existing Store companies, users, and active sessions.
-- ============================================================================

-- 1. Track which app a device_session belongs to.
--    All existing 50+ live Store sessions automatically default to 'store'.
ALTER TABLE device_sessions
    ADD COLUMN IF NOT EXISTS app_code VARCHAR(32) NOT NULL DEFAULT 'store';

CREATE INDEX IF NOT EXISTS idx_ds_user_device_app_active
    ON device_sessions (user_id, device_id, app_code)
    WHERE revoked_at IS NULL;

-- 2. App-agnostic company memberships (so HR-only / Invoice-only users
--    do NOT need a row in Store's company_employees table).
CREATE TABLE IF NOT EXISTS company_memberships (
    company_id BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    user_id    UUID   NOT NULL REFERENCES company_users(user_id) ON DELETE CASCADE,
    is_owner   BOOLEAN NOT NULL DEFAULT false,
    is_active  BOOLEAN NOT NULL DEFAULT true,
    joined_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (company_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_cm_user_active
    ON company_memberships (user_id) WHERE is_active = true;

-- Backfill all existing Store users into company_memberships safely.
INSERT INTO company_memberships (company_id, user_id, is_owner, is_active, joined_at)
SELECT ce.company_id,
       ce.user_id,
       (cr.role_name = 'owner') AS is_owner,
       ce.is_active,
       ce.joined_at
FROM company_employees ce
JOIN company_roles cr ON cr.role_id = ce.role_id
ON CONFLICT (company_id, user_id) DO NOTHING;

-- 3. Allow creating a company for HR-only or Invoice-only customers
--    without forcing a Store plan. Existing companies keep plan = 'store'.
ALTER TABLE companies
    ALTER COLUMN plan DROP NOT NULL,
    ALTER COLUMN plan DROP DEFAULT;