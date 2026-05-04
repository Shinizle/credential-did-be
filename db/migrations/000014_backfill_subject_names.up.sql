-- Backfill subject_name in pending_requests from the users table
-- for any requests where subject_name is NULL but the user exists by DID
UPDATE pending_requests pr
SET subject_name = u.full_name
FROM users u
WHERE u.did = pr.subject_did
  AND pr.subject_name IS NULL
  AND u.full_name IS NOT NULL;
