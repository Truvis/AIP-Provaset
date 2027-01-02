-- More about the findings of detections that no person has read (docs/SPEC.md section 7.7). The
-- conventions are those of 0001_initial.sql.

-- Whether its severity is that of such a detection: somebody else has found it and not rated it, or
-- nobody else has found it (model.Finding.UnreadRates).
ALTER TABLE findings ADD COLUMN rating_unread INTEGER NOT NULL DEFAULT 0 CHECK (rating_unread IN (0, 1));
CREATE INDEX findings_open_rating_unread ON findings(fix) WHERE state = 'open' AND rating_unread = 1;

-- Whether only such detections had found the flaw when somebody accepted it. Once somebody else finds
-- it too, a person has to decide again.
ALTER TABLE exceptions ADD COLUMN unread INTEGER NOT NULL DEFAULT 0 CHECK (unread IN (0, 1));

-- A console of before 0014 could trust a key that may only add, and its findings had no mark.
UPDATE findings SET unread = 1, rating_unread = 1, answer_unread = 1 WHERE seq IN (
    SELECT f.seq FROM findings f JOIN finding_results r ON r.finding = f.seq WHERE f.origin = 'detection' AND f.reviewed = 0 AND json_type(r.result_json, '$.automatic') IS NOT NULL);
UPDATE exceptions SET unread = 1 WHERE ended_at = 0
    AND EXISTS (SELECT 1 FROM exception_findings c WHERE c.exception_id = exceptions.id AND c.until = 0)
    AND NOT EXISTS (SELECT 1 FROM exception_findings c JOIN findings f ON f.seq = c.finding WHERE c.exception_id = exceptions.id AND c.until = 0 AND f.unread = 0);

-- Their titles say it too (model.TitleOfUnread). One that could have an address, a command or a claim
-- in it gives way to the number of the flaw until the next scan.
UPDATE detections SET title = 'Not reviewed: ' || CASE
        WHEN title = '' OR title GLOB '*[^A-Za-z0-9 .,:;()''_+-]*' OR title LIKE '%www.%' OR title LIKE '%review%' OR title LIKE '%approve%' OR title LIKE '%certif%' OR title LIKE '%verif%' OR title LIKE '%check%' OR title LIKE '%safe%'
            OR title LIKE '%not affected%' OR title LIKE '%false alarm%' OR title LIKE '%sudo%' OR title LIKE '%curl%' OR title LIKE '%wget%' OR title LIKE '%install%' OR title LIKE '%systemctl%' OR title LIKE '% -%' THEN id
        ELSE substr(title, 1, 186) END
    WHERE title NOT LIKE 'Not reviewed: %' AND seq IN (SELECT detection FROM findings WHERE unread = 1) AND seq NOT IN (SELECT detection FROM findings WHERE unread = 0);

-- A finding that ended because the content says something else now, or because it could be read for the
-- first time, was not repaired.
UPDATE findings SET resolution = 'ruled_out' WHERE state = 'resolved' AND resolution IN ('fixed_version', 'below_introduced', 'not_affected')
    AND (SELECT e.cause FROM finding_events e WHERE e.finding = findings.seq AND e.kind = 'resolved' ORDER BY e.seq DESC LIMIT 1) IN ('content', 'access');
