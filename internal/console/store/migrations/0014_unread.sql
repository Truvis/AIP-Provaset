-- Whether nothing but a detection that no person has read has made a finding (docs/SPEC.md section
-- 7.7). The version that it names ends the finding, and it stands for no update as soon as somebody
-- else names one. The conventions are those of 0001_initial.sql. No console of before has trusted
-- a key that may only add, so nothing has to be counted again.
ALTER TABLE findings ADD COLUMN unread INTEGER NOT NULL DEFAULT 0 CHECK (unread IN (0, 1));

-- They are few, and every list of things to fix asks for them.
CREATE INDEX findings_open_unread ON findings(fix) WHERE state = 'open' AND unread = 1;
