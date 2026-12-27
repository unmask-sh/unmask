-- 0058 drop the cookie-failure index.  SQLite only: MariaDB never had it (see
-- 0037).  The file keeps the migration number allocated on both drivers; the
-- body is a no-op marker.
SELECT 1 WHERE 0;
