-- Auto-sync Store's company_employees -> Auth's company_memberships
CREATE OR REPLACE FUNCTION sync_company_employee_to_membership()
RETURNS TRIGGER AS $$
DECLARE
    v_is_owner BOOLEAN := false;
BEGIN
    SELECT (role_name = 'owner') INTO v_is_owner
    FROM company_roles WHERE role_id = NEW.role_id;

    INSERT INTO company_memberships (company_id, user_id, is_owner, is_active, joined_at)
    VALUES (NEW.company_id, NEW.user_id, COALESCE(v_is_owner, false), NEW.is_active, NEW.joined_at)
    ON CONFLICT (company_id, user_id) DO UPDATE
        SET is_owner   = company_memberships.is_owner OR EXCLUDED.is_owner,
            is_active  = EXCLUDED.is_active,
            updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sync_ce_to_membership ON company_employees;
CREATE TRIGGER trg_sync_ce_to_membership
    AFTER INSERT OR UPDATE OF is_active, role_id ON company_employees
    FOR EACH ROW EXECUTE FUNCTION sync_company_employee_to_membership();