"""Read-only source observation availability. No provider connection or data fetch."""
from internal.contracts.service import Response
from internal.runtime.ga4_customer_repository import CustomerGA4Repository,project_observation
from internal.runtime.play_country_status_repository import PlayCountryStatusRepository,project_play_status
from internal.runtime.apple_customer_repository import CustomerAppleRepository
SOURCES=("ga4","firebase","google_play","app_store","apple_ads","meta")
def status(ga4,play,digest,apple=None):
    if type(digest) is not bytes or len(digest)!=32:return Response(401,{})
    rows={k:{"state":"NOT_VERIFIED","asOf":None} for k in SOURCES}
    if type(ga4) is CustomerGA4Repository:
        r=ga4.latest(digest)
        if r.status==401:return Response(401,{})
        v=project_observation(r.body) if r.status==200 else None
        if v is not None:
            # Both labels refer to the same app-stream observation, not two independent credentials.
            for k in ("ga4","firebase"):rows[k]={"state":"OBSERVED","asOf":v["asOf"]}
    if type(play) is PlayCountryStatusRepository:
        r=play.latest(digest)
        if r.status==401:return Response(401,{})
        v=project_play_status(r.body) if r.status==200 else None
        if v is not None:rows["google_play"]=v
    if type(apple) is CustomerAppleRepository:
        r=apple.latest(digest)
        if r.status==401:return Response(401,{})
        if r.status==200:rows["apple_ads"]={"state":"OBSERVED","asOf":r.body["asOf"]}
    return Response(200,{"sources":rows,"readOnly":True,"providerRequestMade":False})
