\set ON_ERROR_STOP on
INSERT INTO smarton.tenants VALUES ('a',true),('b',true);
INSERT INTO smarton.memberships VALUES ('a','p','viewer',true),('a','revoked','viewer',true),('a','expired','viewer',true),('b','p','viewer',true);
INSERT INTO smarton.sources VALUES ('a','src',true),('b','src',true);
INSERT INTO smarton.grants VALUES
 ('a','p','src','snapshot:read',now()+interval '1 day',NULL),
 ('a','revoked','src','snapshot:read',now()+interval '1 day',now()),
 ('a','expired','src','snapshot:read',now()-interval '1 day',NULL),
 ('b','p','src','snapshot:read',now()+interval '1 day',NULL);
INSERT INTO smarton.snapshots VALUES ('a','src','report',1,now()+interval '1 day',111),('b','src','report',1,now()+interval '1 day',222);
