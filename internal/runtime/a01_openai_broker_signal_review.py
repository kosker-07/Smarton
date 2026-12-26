"""A01 managed OpenAI worker/broker exact hash-only signal, review-only.

The existing DeepSeek BrokerWorkerTransport _exact_request hashes a DeepSeek
payload, and the managed OpenAI positive broker reconstructs the exact request
from an immutable root bundle, but does not receive a worker request frame.
This pure compatibility module supplies only a bounded commitment frame for
a future independently provisioned authenticated peer. It never accepts
source bytes from the wire, a key, URI, credential reference, worker role,
authority assertion, or new epoch. It does not change either existing path.

Before actual startup, an independent product receipt, genuine canonical
binding/epoch, current lease/attempt, held budget and approved launch must
exist and be revalidated by the existing broker. The immutable binding must
be loaded by the existing root descriptor verifier and actual kernel peer
must be reverified by existing _peer; calling these pure helpers is not
proof that either step happened. No provider call/socket/DB/receipt/claim.
"""
from hashlib import sha256
from internal.runtime.provider_broker_process_proposal import ProviderPeerBinding,_binding_valid,_wire
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.skills.openai_transport import _payload
from internal.skills.role_execution import TransportRequest

_KIND="managed-openai-a01-request-review-v1"
_MAX=512

def _exact(req,b,clock):
    if (type(req)is not TransportRequest or type(b)is not ProviderPeerBinding or
        req.role!="A01" or req.provider!="openai" or req.route!="gpt-primary" or
        not _binding_valid(b,clock) or b.generation!=1 or
        type(req.deadline)is not int or not clock()<b.expires_at<=req.deadline):
        return False
    try:
        return (req.request_sha256==b.request_sha256 and
            sha256(_payload(req)).hexdigest()==b.payload_sha256 and
            exact_request_shape_sha256(req)==b.request_shape_sha256 and
            all(e.tenant==b.tenant for e in req.evidence))
    except Exception:return False

def make_a01_openai_review_signal(request,binding,*,clock,review_enabled=False):
    """Pure worker frame; no peer, no trusted launch authority, no send."""
    if review_enabled is not True:return None
    try:
        if not callable(clock) or not _exact(request,binding,clock):return None
        b=binding
        frame=_wire({"kind":_KIND,"launch_sha256":b.launch_sha256,
            "launch_epoch":b.launch_epoch,"request_sha256":b.request_sha256,
            "payload_sha256":b.payload_sha256,"request_shape_sha256":b.request_shape_sha256})
        return frame if 0<len(frame)<=_MAX else None
    except Exception:return None

def verify_a01_openai_review_signal(frame,broker_reconstructed_request,binding,*,clock,review_enabled=False):
    """Pure broker comparison to independently reconstructed immutable request.

    Strict canonical bytes comparison rejects unknown fields, extra data,
    alternate route/model/epochs and noncanonical JSON; returns only shape
    compatibility, NEVER permits broker admission or production transport.
    """
    if review_enabled is not True or type(frame)is not bytes or not 0<len(frame)<=_MAX:return False
    expected=make_a01_openai_review_signal(broker_reconstructed_request,binding,clock=clock,review_enabled=True)
    return expected is not None and frame==expected

def required_review_state():
    return {"execution_authorized":False,"transport_authorized":False,
            "metadata_authorized":False,"product_receipt_required":True,
            "actual_authenticated_peer_required":True,"canonical_epoch_required":True}
