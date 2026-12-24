\set ON_ERROR_STOP 1
BEGIN;
INSERT INTO snapshot_v1.tenant VALUES ('Lale'),('Çam');
INSERT INTO snapshot_v1.membership VALUES ('Lale','Okur','viewer',true),('Çam','Okur','viewer',true);
INSERT INTO snapshot_v1.source VALUES ('Lale','özet','verified'),('Çam','özet','verified');
INSERT INTO snapshot_v1.read_grant VALUES ('Lale','Okur','özet',ARRAY['snapshot:read'],true,4102444800),('Çam','Okur','özet',ARRAY['snapshot:read'],true,4102444800);
INSERT INTO snapshot_v1.snapshot VALUES ('Lale','özet',1,'özet',4102444800,12),('Çam','özet',1,'özet',4102444800,37),('Çam','yalnız',1,'özet',4102444800,99);
INSERT INTO snapshot_v1.queue_grant VALUES ('Lale','Okur',true,statement_timestamp()+interval '1 hour'),('Çam','Okur',true,statement_timestamp()+interval '1 hour');
COMMIT;
