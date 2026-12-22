-- Pre-login server-owned challenge state. Digests only, no provider/browser tokens.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.oidc_challenge (
 state_digest bytea PRIMARY KEY CHECK(octet_length(state_digest)=32),
 nonce_digest bytea NOT NULL UNIQUE CHECK(octet_length(nonce_digest)=32),
 pkce_digest bytea NOT NULL UNIQUE CHECK(octet_length(pkce_digest)=32),
 browser_digest bytea NOT NULL CHECK(octet_length(browser_digest)=32),
 provider_digest bytea NOT NULL CHECK(octet_length(provider_digest)=32),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '10 minutes'),
 claim_digest bytea UNIQUE CHECK(claim_digest IS NULL OR octet_length(claim_digest)=32),
 claimed_at timestamptz,
 redeemed_at timestamptz,
 CHECK((claim_digest IS NULL)=(claimed_at IS NULL)),
 CHECK(claimed_at IS NULL OR claimed_at>=issued_at AND claimed_at<expires_at),
 CHECK(redeemed_at IS NULL OR (claimed_at IS NOT NULL AND redeemed_at>=claimed_at AND redeemed_at<expires_at))
);
ALTER TABLE snapshot_v1.oidc_challenge ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.oidc_challenge FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.oidc_challenge TO snapshot_owner
 USING(session_user='oidc_challenge_runtime')
 WITH CHECK(session_user='oidc_challenge_runtime');
REVOKE ALL ON snapshot_v1.oidc_challenge FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO oidc_challenge_runtime;
CREATE FUNCTION snapshot_v1.issue_oidc_challenge(st bytea,no bytea,pk bytea,br bytea,pr bytea,ttl integer)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE instant timestamptz;
 BEGIN
   IF session_user<>'oidc_challenge_runtime' OR st IS NULL OR octet_length(st)<>32
      OR no IS NULL OR octet_length(no)<>32 OR pk IS NULL OR octet_length(pk)<>32
      OR br IS NULL OR octet_length(br)<>32 OR pr IS NULL OR octet_length(pr)<>32
      OR ttl IS NULL OR ttl NOT BETWEEN 1 AND 600 THEN RETURN false; END IF;
   instant:=clock_timestamp();
   INSERT INTO snapshot_v1.oidc_challenge(state_digest,nonce_digest,pkce_digest,browser_digest,provider_digest,issued_at,expires_at)
      VALUES(st,no,pk,br,pr,instant,instant+ttl*interval '1 second') ON CONFLICT DO NOTHING;
   RETURN FOUND;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.claim_oidc_challenge(st bytea,no bytea,pk bytea,br bytea,pr bytea,cl bytea)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE r snapshot_v1.oidc_challenge%ROWTYPE;
 instant timestamptz;
 BEGIN
   IF session_user<>'oidc_challenge_runtime' OR st IS NULL OR octet_length(st)<>32
      OR no IS NULL OR octet_length(no)<>32 OR pk IS NULL OR octet_length(pk)<>32
      OR br IS NULL OR octet_length(br)<>32 OR pr IS NULL OR octet_length(pr)<>32
      OR cl IS NULL OR octet_length(cl)<>32 THEN RETURN false; END IF;
   SELECT * INTO r FROM snapshot_v1.oidc_challenge
    WHERE state_digest=st AND nonce_digest=no AND pkce_digest=pk AND browser_digest=br AND provider_digest=pr
    FOR UPDATE;
   IF NOT FOUND THEN RETURN false; END IF;
   -- Check database wall clock after a possibly contended lock, not statement start.
   instant:=clock_timestamp();
   IF r.claim_digest IS NOT NULL OR r.redeemed_at IS NOT NULL OR instant<r.issued_at OR instant>=r.expires_at
     THEN RETURN false; END IF;
   UPDATE snapshot_v1.oidc_challenge SET claim_digest=cl,claimed_at=instant WHERE state_digest=st;
   RETURN FOUND;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.redeem_oidc_nonce(st bytea,no bytea,br bytea,pr bytea,cl bytea)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE r snapshot_v1.oidc_challenge%ROWTYPE;
 instant timestamptz;
 BEGIN
   IF session_user<>'oidc_challenge_runtime' OR st IS NULL OR octet_length(st)<>32
      OR no IS NULL OR octet_length(no)<>32 OR br IS NULL OR octet_length(br)<>32
      OR pr IS NULL OR octet_length(pr)<>32 OR cl IS NULL OR octet_length(cl)<>32 THEN RETURN false; END IF;
   SELECT * INTO r FROM snapshot_v1.oidc_challenge
    WHERE state_digest=st AND nonce_digest=no AND browser_digest=br AND provider_digest=pr
      AND claim_digest=cl FOR UPDATE;
   IF NOT FOUND THEN RETURN false; END IF;
   instant:=clock_timestamp();
   IF r.claimed_at IS NULL OR r.redeemed_at IS NOT NULL OR instant<r.claimed_at OR instant>=r.expires_at
     THEN RETURN false; END IF;
   UPDATE snapshot_v1.oidc_challenge SET redeemed_at=instant WHERE state_digest=st;
   RETURN FOUND;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.issue_oidc_challenge(bytea,bytea,bytea,bytea,bytea,integer),
 snapshot_v1.claim_oidc_challenge(bytea,bytea,bytea,bytea,bytea,bytea),
 snapshot_v1.redeem_oidc_nonce(bytea,bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.issue_oidc_challenge(bytea,bytea,bytea,bytea,bytea,integer),
 snapshot_v1.claim_oidc_challenge(bytea,bytea,bytea,bytea,bytea,bytea),
 snapshot_v1.redeem_oidc_nonce(bytea,bytea,bytea,bytea,bytea) TO oidc_challenge_runtime;
COMMIT;
