-- Empty rollback only. Refuse to erase any independent purpose record or decision.
BEGIN;
SET LOCAL ROLE snapshot_owner;
PERFORM 1;
