"""Exact bounded GA4 catalogue constants; no I/O or provider dependencies."""
from types import MappingProxyType
# Same metrics and explicit periods; separate report permission for each shape.
CATALOG=MappingProxyType({'overview':None,'channels':'sessionDefaultChannelGroup','daily':'date'})
METRICS=('sessions','engagedSessions','activeUsers','keyEvents')
CHANNELS=frozenset(('Direct','Organic Search','Paid Search','Organic Social','Paid Social','Referral','Email','Display','Organic Video','Paid Video','Affiliates','Audio','SMS','Mobile Push Notifications','Organic Shopping','Paid Shopping','Cross-network','Paid Other','Unassigned'))
MAX=2**53-1
MIN_GROUP=20
