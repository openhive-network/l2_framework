\set ON_ERROR_STOP on
\timing on
CALL public.keyauth_gt_main('keyauth_gt', 107000000);
SELECT 'keyauth_gt at block ' || hive.app_get_current_block_num('keyauth_gt') AS status;
