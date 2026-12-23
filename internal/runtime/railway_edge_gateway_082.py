"""Explicit Railway HTTP-edge candidate; authentication never derives from ingress headers.
The user-facing HTTPS termination must be independently verified outside this module.
The gateway->private WSGI hop always uses actual TLS with pinned client identity.
"""
import ipaddress
from http.server import ThreadingHTTPServer
from .railway_owner_ingress_081 import PublicRequest, _tls_client

class RailwayEdgeRequest(PublicRequest):
    def _forward(self):
        # Every request is untrusted; private direct callers are not a privileged
        # path. Do not read X-Forwarded-* or trust a remote address.
        return self._forward_untrusted()
    do_GET=_forward
    do_HEAD=_forward
    do_POST=_forward

class RailwayEdgeGateway(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,bind,*,app_address,app_port,app_sni,app_tls,assets,external_https_reviewed=False):
        # This is an operator-controlled deployment gate, not evidence by itself.
        if external_https_reviewed is not True or not _tls_client(app_tls):
            raise ValueError('external HTTPS and private TLS review required')
        self.app_address=str(ipaddress.ip_address(app_address));self.app_port=app_port
        self.app_sni=app_sni;self.app_tls=app_tls;self.assets=frozenset(assets)
        super().__init__(bind,RailwayEdgeRequest)
