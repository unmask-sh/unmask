-- 0058 drop the cookie-failure index.
--
-- The "Cookie error" card of the statistics page read the passes whose cookie
-- did not stick, through a partial index of its own (0037).  Most who end on
-- the screen that asks for cookies never get that far: the page tries a cookie
-- before it asks for anything else.  The card counts the screens now (phase
-- cookie_err), which the index of the phases serves, and nothing reads this
-- one any more.  It holds a few rows; dropping it takes no time.
DROP INDEX IF EXISTS idx_unmask_event_cookie_fail;
