-- 0057 ai_reads: what the AI companies' crawlers read, and whom the AI
-- services sent.  See the sqlite counterpart for the rationale.
--
-- path is compared byte for byte (utf8mb4_bin): /Guide and /guide are two
-- pages, and the default collation would make them one.
CREATE TABLE IF NOT EXISTS unmask_ai_read_hourly (
    bucket_hour BIGINT NOT NULL COMMENT 'hour bucket (unix epoch seconds / 3600, UTC)',
    site        VARCHAR(64) NOT NULL COMMENT 'request $host as the per-site tables bucket it',
    crawler     VARCHAR(48) NOT NULL COMMENT 'the AI crawler name (aiagents.Crawler.Name)',
    ident       VARCHAR(8) NOT NULL COMMENT 'what stands behind the name: range (the address is on the list its company publishes), claim (no list to check against), own (Claude Code, from its user computer), spoof (on none of the published addresses)',
    page_reads  BIGINT NOT NULL DEFAULT 0 COMMENT 'answered 200 with a page (HTML, text, Markdown, PDF): what the read-by-AI page counts',
    files       BIGINT NOT NULL DEFAULT 0 COMMENT 'answered with anything else: an image, a stylesheet, a feed',
    robots      BIGINT NOT NULL DEFAULT 0 COMMENT 'robots.txt',
    sitemaps    BIGINT NOT NULL DEFAULT 0 COMMENT 'a sitemap file',
    unchanged   BIGINT NOT NULL DEFAULT 0 COMMENT 'answered 304: the crawler has the page already',
    missing     BIGINT NOT NULL DEFAULT 0 COMMENT 'answered 404 or 410',
    moved       BIGINT NOT NULL DEFAULT 0 COMMENT 'answered with a redirect',
    held        BIGINT NOT NULL DEFAULT 0 COMMENT 'answered by unmask: a challenge or a refusal',
    other       BIGINT NOT NULL DEFAULT 0 COMMENT 'the rest: another method, an error, a refusal of the site itself',
    last_read   BIGINT NOT NULL DEFAULT 0 COMMENT 'time of the latest page read (unix epoch seconds, 0 = none)',
    PRIMARY KEY (bucket_hour, site, crawler, ident),
    KEY idx_ai_read_site_hour (site, bucket_hour)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Per-hour requests under each AI crawler name, by what they came to (the read-by-AI page)';

CREATE TABLE IF NOT EXISTS unmask_ai_page_daily (
    bucket_day  BIGINT NOT NULL COMMENT 'day bucket (unix epoch seconds / 86400, UTC)',
    site        VARCHAR(64) NOT NULL COMMENT 'request $host as the per-site tables bucket it',
    path        VARCHAR(200) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL COMMENT 'path of the page up to the query (truncated to 200); empty = the pages past the list of the day',
    crawler     VARCHAR(48) NOT NULL COMMENT 'the AI crawler name; empty on the row with no path',
    cnt         BIGINT NOT NULL DEFAULT 0 COMMENT 'page reads',
    hours       VARCHAR(512) NOT NULL DEFAULT '' COMMENT 'the page reads by UTC hour, "hour:count" separated by spaces',
    last_read   BIGINT NOT NULL DEFAULT 0 COMMENT 'time of the latest one (unix epoch seconds)',
    paths       BLOB COMMENT 'HyperLogLog sketch of the paths, on the row with no path',
    PRIMARY KEY (bucket_day, site, path, crawler),
    KEY idx_ai_page_site_day (site, bucket_day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Per-day pages AI crawlers read, the most read ones of a site (the read-by-AI page)';

CREATE TABLE IF NOT EXISTS unmask_ai_visit_hourly (
    bucket_hour BIGINT NOT NULL COMMENT 'hour bucket (unix epoch seconds / 3600, UTC)',
    site        VARCHAR(64) NOT NULL COMMENT 'request $host as the per-site tables bucket it',
    service     VARCHAR(16) NOT NULL COMMENT 'the AI service the link was in (aiagents.Service.ID)',
    visitor     VARCHAR(16) NOT NULL COMMENT 'digest of client address and User-Agent (16 hex); empty = the ones past the list of the hour',
    cnt         BIGINT NOT NULL DEFAULT 0 COMMENT 'people: 1, or the number of the ones past the list',
    seen_at     BIGINT NOT NULL DEFAULT 0 COMMENT 'time of the visit (unix epoch seconds)',
    path        VARCHAR(200) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL DEFAULT '' COMMENT 'the page opened first (path up to the query, truncated to 200)',
    PRIMARY KEY (bucket_hour, site, service, visitor),
    KEY idx_ai_visit_visitor (visitor, bucket_hour),
    KEY idx_ai_visit_site_hour (site, bucket_hour)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='People who followed a link an AI service gave them, one row a person in 24 hours (the read-by-AI page)';
