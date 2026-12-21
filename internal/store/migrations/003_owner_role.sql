-- Introduce organization and project owner roles (owner > admin > ...).
-- 1. Promote existing organization admins to owner if no organization owner exists yet,
--    preserving full administrative and project-deletion control on upgrades.
UPDATE users
SET role = 'owner', updated_at = NOW()
WHERE role = 'admin'
  AND NOT EXISTS (SELECT 1 FROM users WHERE role = 'owner');

-- 2. Ensure every existing project's creator holds the project owner role when no owner exists yet.
INSERT INTO project_members(project_id, user_id, role)
SELECT p.id, p.created_by, 'owner'
FROM projects p
WHERE p.created_by IS NOT NULL
  AND NOT EXISTS (
      SELECT 1 FROM project_members pm WHERE pm.project_id = p.id AND pm.role = 'owner'
  )
ON CONFLICT (project_id, user_id) DO UPDATE SET role = 'owner';

-- 3. For any remaining project without an explicit owner (e.g., creator was removed),
--    promote its existing project admins to owner.
UPDATE project_members pm
SET role = 'owner'
WHERE pm.role = 'admin'
  AND NOT EXISTS (
      SELECT 1 FROM project_members existing
      WHERE existing.project_id = pm.project_id AND existing.role = 'owner'
  );
