-- 0057 ai_reads: what the AI companies' crawlers read, and whom the AI
-- services sent.
--
-- The crawler counters say how many requests an AI crawler made and how many
-- of them were challenged.  An owner of a site asks something else: how often
-- was a page of mine read by an AI, which one, for what, and did anybody come
-- from it.  Most requests of a crawler are not a page read -- robots.txt, a
-- stylesheet, a page that has not changed since -- so the number of requests
-- is no answer, and the requests themselves are in no table: a crawler that is
-- let through writes no event.
--
-- Three tables, all filled from the access log and kept for about three
-- months, so that the last 30 days can be told against the 30 before them.
-- (/unmask/admin/ai-reads/ reads them; nothing else does, and nothing is
-- decided by them.)
--
-- unmask_ai_read_hourly: per hour, site and crawler, what its requests came
-- to.  Every request under an AI crawler's name is in exactly one of the
-- counters, so the page can say what it did not count, and why.
--
-- crawler : the name (aiagents.Crawler.Name).
-- ident   : what stands behind the name.  range = the address is on the list
--           its company publishes; claim = there is no list to check it
--           against; own = Claude Code, which reads from its user's own
--           computer; spoof = the company publishes its addresses and this is
--           none of them.  A spoof's requests are in the counters too and are
--           nobody's page reads.
CREATE TABLE IF NOT EXISTS unmask_ai_read_hourly (
    bucket_hour INTEGER NOT NULL,            -- hour bucket (unix epoch seconds / 3600, UTC)
    site        VARCHAR(64) NOT NULL,        -- request $host as the per-site tables bucket it
    crawler     VARCHAR(48) NOT NULL,        -- the AI crawler's name (aiagents.Crawler.Name)
    ident       VARCHAR(8) NOT NULL,         -- what stands behind the name: range, claim, own, spoof
    page_reads  INTEGER NOT NULL DEFAULT 0,  -- answered 200 with a page (HTML, text, Markdown, PDF): what "read by AI" counts
    files       INTEGER NOT NULL DEFAULT 0,  -- answered with anything else: an image, a stylesheet, a feed
    robots      INTEGER NOT NULL DEFAULT 0,  -- robots.txt
    sitemaps    INTEGER NOT NULL DEFAULT 0,  -- a sitemap file
    unchanged   INTEGER NOT NULL DEFAULT 0,  -- answered 304: the crawler has the page already
    missing     INTEGER NOT NULL DEFAULT 0,  -- answered 404 or 410
    moved       INTEGER NOT NULL DEFAULT 0,  -- answered with a redirect
    held        INTEGER NOT NULL DEFAULT 0,  -- answered by unmask: a challenge or a refusal
    other       INTEGER NOT NULL DEFAULT 0,  -- the rest: another method, an error, a refusal of the site's own
    last_read   INTEGER NOT NULL DEFAULT 0,  -- time of the latest page read (unix epoch seconds, 0 = none)
    PRIMARY KEY (bucket_hour, site, crawler, ident)
);
-- One site over a window, as the other per-site tables have it: the key leads
-- with the hour, and without this the rows of every site are walked for one.
CREATE INDEX IF NOT EXISTS idx_ai_read_site_hour ON unmask_ai_read_hourly (site, bucket_hour);

-- unmask_ai_page_daily: the pages read, per day.  At most a few hundred paths
-- of a site a day, the most read ones; what is past that is in one row with
-- an empty path, as a count and a sketch of the paths, so the number of pages
-- can still be told.  The reads of a spoof are not here.
--
-- hours : the row's reads by UTC hour, "13:2 15:1".  The page counts by the
--         reader's own days, which start at any hour of a UTC one.
CREATE TABLE IF NOT EXISTS unmask_ai_page_daily (
    bucket_day  INTEGER NOT NULL,                   -- day bucket (unix epoch seconds / 86400, UTC)
    site        VARCHAR(64) NOT NULL,               -- request $host as the per-site tables bucket it
    path        VARCHAR(200) NOT NULL,              -- the page's path up to the query (truncated to 200); empty = the pages past the day's list
    crawler     VARCHAR(48) NOT NULL,               -- the AI crawler's name; empty on the row with no path
    cnt         INTEGER NOT NULL DEFAULT 0,         -- page reads
    hours       VARCHAR(512) NOT NULL DEFAULT '',   -- the page reads by UTC hour, "hour:count" separated by spaces
    last_read   INTEGER NOT NULL DEFAULT 0,         -- time of the latest one (unix epoch seconds)
    paths       BLOB,                               -- HyperLogLog sketch of the paths, on the row with no path
    PRIMARY KEY (bucket_day, site, path, crawler)
);
CREATE INDEX IF NOT EXISTS idx_ai_page_site_day ON unmask_ai_page_daily (site, bucket_day);

-- unmask_ai_visit_hourly: the people who opened a link an AI service gave
-- them.  One row a person, who counts once in 24 hours for a site; past a
-- bound per hour and site the rest are a count on a row with no visitor.  No
-- address is kept: visitor is a digest of the address and the User-Agent,
-- there to tell a second visit from a second person.
CREATE TABLE IF NOT EXISTS unmask_ai_visit_hourly (
    bucket_hour INTEGER NOT NULL,                   -- hour bucket (unix epoch seconds / 3600, UTC)
    site        VARCHAR(64) NOT NULL,               -- request $host as the per-site tables bucket it
    service     VARCHAR(16) NOT NULL,               -- the AI service the link was in (aiagents.Service.ID)
    visitor     VARCHAR(16) NOT NULL,               -- digest of client address and User-Agent (16 hex); empty = the ones past the hour's list
    cnt         INTEGER NOT NULL DEFAULT 0,         -- people: 1, or the number of the ones past the list
    seen_at     INTEGER NOT NULL DEFAULT 0,         -- time of the visit (unix epoch seconds)
    path        VARCHAR(200) NOT NULL DEFAULT '',   -- the page opened first (path up to the query, truncated to 200)
    PRIMARY KEY (bucket_hour, site, service, visitor)
);
-- Has this visitor been counted in the last day: asked once for each visit
-- that is about to be written.
CREATE INDEX IF NOT EXISTS idx_ai_visit_visitor ON unmask_ai_visit_hourly (visitor, bucket_hour);
CREATE INDEX IF NOT EXISTS idx_ai_visit_site_hour ON unmask_ai_visit_hourly (site, bucket_hour);
