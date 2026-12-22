# W17 marketing aggregate report boundary (provisional)
Exact base #34 1fa676edc1fa19f533a46b80cd8741824f7cb7f6. P09 remains
read-only marketing aggregate scope: Apple Ads campaign-group grant (A11,
A13/A14); GA4/Firebase property Viewer/analytics.readonly (A13/A14). The
existing W09 request contract, two current authorization reads, freshness
limits and sanitized audit acknowledgement are reused unchanged. W16 store
adapters and all database migrations are untouched.

## Current primary provider documentation checked 2026-12-22
Apple's legacy Campaign Management API v5 is deprecated; Apple lists a
2027-01-26 sunset. Use the successor Apple Ads Platform API for a future
authorized implementation, not the legacy route:
- [Legacy reports / sunset](https://developer.apple.com/documentation/apple_ads/reports?changes=_1)
- [Platform campaign aggregate report](https://developer.apple.com/documentation/apple-ads-platform-api/get-app-campaign-reports?changes=l_1%2Cl_1)
- [Platform reporting options](https://developer.apple.com/documentation/apple-ads-platform-api/reports?changes=l_1%2Cl_1)
- [Campaign identity](https://developer.apple.com/documentation/apple-ads-platform-api/appsreportingcampaign?changes=l_1%2Cl_1)
- [Apps performance metrics](https://developer.apple.com/documentation/apple-ads-platform-api/appsmetrics?changes=_3__2%2C_3__2)

The current campaign report operation is a read query despite POST:
api.ads.apple.com/v1/reports/apps/campaigns/query. Use one exact campaign
filter, no groupBy segmentation, a single UTC day, omit granularity entirely, taps, complete pagination
and one matching app campaign metadata row. Verify adAccountId, campaign id,
APPSTORE_APP and promotedObjectId (Adam ID) against private inventory.
No request is sent here. No bids, budgets, ads, spend amounts, search terms,
audience/user targeting or reports of Apple Maps brands are accepted.

Google's Data API method properties.runReport supports aggregate metric
sessions and date/streamId/platform dimensions. Sessions count session starts;
not installs, unique users, conversions or purchase events. The approved
future query must use one fixed date, exact streamId and app platform, no
other dimensions or user-level breakdown, omit currencyCode override so the verified
property currency is authoritative, property endpoint bound to the
authorized account, and complete one-row output. The package/bundle ID and
Firebase app ID are confirmed via approved stream inventory, not presumed
to be raw report fields. Google's source metadata exposes thresholding,
sampling, truncation, data-loss/other bucket and schema restrictions; any
such condition or ambiguity fails closed in this candidate.
- [GA4 runReport](https://developers.google.com/analytics/devguides/reporting/data/v1/rest/v1beta/properties/runReport)
- [Report response and row count](https://developers.google.com/analytics/devguides/reporting/data/v1/rest/v1beta/RunReportResponse)
- [Report metadata](https://developers.google.com/analytics/devguides/reporting/data/v1/rest/v1beta/ResponseMetaData)
- [Metrics and dimensions](https://developers.google.com/analytics/devguides/reporting/data/v1/api-schema)
- [Exact dimension filters](https://developers.google.com/analytics/devguides/reporting/data/v1/rest/v1beta/FilterExpression)
- [Data-stream identity](https://developers.google.com/analytics/devguides/config/admin/v1/rest/v1beta/properties.dataStreams)
- [Property ID / Firebase](https://developers.google.com/analytics/devguides/reporting/data/v1/property-id)
- [GA freshness](https://support.google.com/analytics/answer/11198161?hl=en)

GA4 daily processing may take 24–48 hours and data may change during that
time. Neither a retrieval timestamp nor a single row proves finality.
The existing W09 freshness rule (48h retrieval, observed event day no more
than 2 UTC days earlier) is not relaxed. W17 additionally requires a closed
local day, no more than two local days before capture, and an independently
verified complete daily projection. If those conditions cannot be established,
the result is unavailable, never a manufactured zero. IANA reporting timezone
is retained for GA; host-local aliases and posix/right zone groups are denied; Apple mode is UTC only. W09's UTC checks can conservatively
deny otherwise usable local-day data near boundaries; policy changes require
separate review. Currency metadata is exact (supported subset EUR/USD/GBP/AED/
TRY), no conversion and no monetary metric is delivered.

## Composition / private ingestion
MarketingReportBroker accepts the same fixed W09 aggregate action,
source/internal account key/metric. It never accepts arbitrary query
parameters, provider account identifiers, dimensions or credentials.

A trusted current authority repository must atomically return a Grant and
MarketingBinding before and after report lookup. Binding pins tenant,
internal account, provider account, app/campaign or property/stream/Firebase
app/platform, currency, timezone, inventory generation and matching current
grant generation. Any grant expiry/revocation, membership change, replaced
generation or changed mapping prevents disclosure. A mapping remap requires
fresh matching authorization; it cannot be inferred from old report data.
The existing schema is not extended here: a real private inventory repository
and its atomic authorization integration remain open.

Report repository supplies an AuthorizedMarketingReport from independently
verified private ingestion. Its SHA-256 binds exact payload and binding
fingerprint; tenant, verified subject, source, account, scope, report version,
source provenance, generation, closed day, timestamp, completeness and
unsegmented mode are checked. Payload is **our strict aggregate projection**,
not Apple's or Google's raw wire response. Trusted ingestion must separately
validate the documented response/request metadata, actual identity and
complete page/row evidence; no source or completeness flag may originate in
model/user input. Strict projection accepts only exact listed count/metadata
fields, rejecting unknown keys, duplicate JSON members, malformed/oversized
payloads, unverified source, partial rows and quality restrictions. An
explicit observed integer zero is valid; no synthetic defaults or totals
derived from incomplete rows. Sanitized audit acknowledgement is required
for authenticated reads before any successful disclosure. Provider identifiers
and raw payloads are never returned; the distinct downstream W17 resultSchemaVersion w17-marketing-aggregate-v1
contains the W09 aggregate plus metric scope/definition, timezone and currency
metadata; it is not the unchanged W09 result DTO.

No real provider report was downloaded or requested, no credential or paid
action used, no API connector/ingestion or new schema activated. Actual
Apple Platform API access and role scoping, customer-owned GA Viewer and
analytics.readonly authorization, ingestion quality and independent review
are still required. Role-specific agent authorization and budget/advertising
execution remain separate broker gates and no write API is implemented.

Evidence: 24 W17 local connector tests and 58 total connector regression
tests. The dedicated exact-head CI runs the same no-network-provider tests.
Synthetic fixture counts are test inputs only; they are not marketing data.
