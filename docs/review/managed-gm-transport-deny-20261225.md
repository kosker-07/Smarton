# Managed GM transport deny (additive review)

The existing shared immutable transport classifier covers A01/A02/A13/A14,
not the GM stage. This separate GM-only stop checks exact deterministic GM
manifest identity or exact mapped GM manifest, including a revoked manifest
or missing mutable mapping. Its two additional BEFORE INSERT triggers on
production_dispatch and deepseek_presend deny a managed GM legacy send
without rewriting any prior trigger/function/ACL. Original canonical
dispatch bodies and, if installed, the existing shared six-trigger catalog,
are prerequisites. No provider, raw key, permit, grant, or send is enabled.

The disposable test uses the exact prior actual GM canonical queue/hold/
attempt path and independent managed manifest, observes old dispatch
metadata without resolving a credential, installs the stop, denies stale
canonical presend and missing mapping, then cleans the synthetic stale row
and denies fresh canonical consume. This is a denial proof only, not a
managed GM current/claim provider authorization or actual deployment. A
positive managed GM path still requires independent enrollment/manifest,
owner/operator/current source/hold/credential locks under the correct
broker runtime identity.
