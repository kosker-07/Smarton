"""Source-only fixed native product-test START peer root-FD operator variant.

No change to historical operator, no DNS rewrite, no arbitrary route.
Both TLS hostname and actual approved private START peer/DB IP are pinned
in private generated test copy; actual root/UID/FD/role checks retained.
"""
from ipaddress import IPv4Address,IPv4Network
from tests.deploy.current115_product_test_owner_current_bridge import compile_product_test_operator_sources,swap,PRODUCT_DB_HOST,need
def compile_peer_operator(*,start_peer_ip,db_ip,private_cidr,issuer_dn):
    net=IPv4Network(private_cidr,strict=True);peer=IPv4Address(start_peer_ip);db=IPv4Address(db_ip)
    need(str(peer)==start_peer_ip and str(db)==db_ip and peer!=db and peer in net and db in net)
    need(net.prefixlen>=16 and net.prefixlen<=30 and any(net.subnet_of(IPv4Network(n)) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    need(peer not in (net.network_address,net.broadcast_address) and db not in (net.network_address,net.broadcast_address))
    need(type(issuer_dn) is str and 1<=len(issuer_dn)<=160 and issuer_dn.startswith(("CN=","/CN=")) and all(c.isascii() and (c.isalnum() or c in "=/._- ") for c in issuer_dn))
    old,fixture=compile_product_test_operator_sources()
    process=swap(old,"DB='smarton'","DB='smarton'\nSTART_PEER="+repr(start_peer_ip)+"\nSERVER_IP="+repr(db_ip)+"\nCLIENT_ISSUER="+repr(issuer_dn))
    process=swap(process,"{'host','port','dbname','user','password','sslmode','sslrootcert','sslcert','sslkey','connect_timeout'}","{'host','hostaddr','port','dbname','user','password','sslmode','sslrootcert','sslcert','sslkey','connect_timeout'}")
    process=swap(process,"    def factory():","    need(d['hostaddr']==START_PEER)\n    def factory():")
    process=swap(process,"s.client_dn,s.client_serial FROM pg_stat_ssl","s.client_dn,s.client_serial,s.issuer_dn,host(inet_client_addr()),host(inet_server_addr()) FROM pg_stat_ssl")
    process=swap(process,"'CN='+role,c.serial_number),(DB,role,role,True,'/CN='+role,c.serial_number)","'CN='+role,c.serial_number,CLIENT_ISSUER,START_PEER,SERVER_IP),(DB,role,role,True,'/CN='+role,c.serial_number,CLIENT_ISSUER,START_PEER,SERVER_IP)")
    fixture=swap(fixture,"host="+PRODUCT_DB_HOST+" port=5432","host="+PRODUCT_DB_HOST+" hostaddr="+start_peer_ip+" port=5432")
    fixture=swap(fixture,"private_process.write_text("+repr(old)+",encoding='utf-8')","private_process.write_text("+repr(process)+",encoding='utf-8')")
    return process,fixture
