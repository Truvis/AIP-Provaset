-- Whether nothing but a detection that no person has read has made a finding (docs/SPEC.md section
-- 7.7). The version that it names ends the finding, and it stands for no update as soon as somebody
-- else names one. The conventions are those of 0001_initial.sql. No console of before has trusted
-- a key that may only add, so nothing has to be counted again.
ALTER TABLE findings ADD COLUMN unread INTEGER NOT NULL DEFAULT 0 CHECK (unread IN (0, 1));

-- Whether the answer to "does it apply here?" rests on such a detection (model.Applies.Unread). The
-- finding itself can come from somebody else.
ALTER TABLE findings ADD COLUMN answer_unread INTEGER NOT NULL DEFAULT 0 CHECK (answer_unread IN (0, 1));

-- They are few, and every list of things to fix asks for them.
CREATE INDEX findings_open_unread ON findings(fix) WHERE state = 'open' AND unread = 1;
CREATE INDEX findings_open_answer_unread ON findings(fix) WHERE state = 'open' AND answer_unread = 1;

-- What of a thing that a scan has found was said by such detections alone: 1 the version that ends
-- it, 2 its rating, 3 both (core.ScanThing).
ALTER TABLE scan_things ADD COLUMN unread INTEGER NOT NULL DEFAULT 0 CHECK (unread BETWEEN 0 AND 3);
