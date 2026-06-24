-- Roles for the l2_framework HAF app, mirroring the convention used by the other
-- HAF apps (e.g. proxy_whitelist, reputation_tracker). The owner role creates and
-- owns the app context/schema and runs the block processor; the user role is for
-- read-only API access (none yet — kept for forward compatibility).
DO $$
BEGIN
  CREATE ROLE l2_framework_owner WITH LOGIN INHERIT IN ROLE hive_applications_owner_group;
EXCEPTION WHEN duplicate_object THEN RAISE NOTICE '%, skipping', SQLERRM USING ERRCODE = SQLSTATE;
END
$$;

DO $$
BEGIN
  CREATE ROLE l2_framework_user WITH LOGIN INHERIT IN ROLE hive_applications_group;
EXCEPTION WHEN duplicate_object THEN RAISE NOTICE '%, skipping', SQLERRM USING ERRCODE = SQLSTATE;
END
$$;

-- haf_admin needs to be able to assume the owner role to drive the install;
-- the owner needs to be able to grant the user read access to its objects.
GRANT l2_framework_owner TO haf_admin;
GRANT l2_framework_user TO l2_framework_owner;
