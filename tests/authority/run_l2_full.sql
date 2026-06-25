\set ON_ERROR_STOP on
\timing on
SET search_path TO l2, hive, hafd, public;
CALL main('l2', 107000000);
SELECT 'l2 at block ' || hive.app_get_current_block_num('l2') AS status;
