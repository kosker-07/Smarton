"""D12 synthetic rehearsal. No provider, queue, or campaign integration."""

import json
from dataclasses import dataclass


@dataclass(frozen=True)
class Sample:
    tenant: str = 'synthetic'
    source_tenant: str = 'synthetic'
    connected: bool = True
    visits: int = 80
    installs: int = 4
    gm_context: str = 'mock-planning'
    review_context: str = 'mock-review'
    review_allowed: bool = True
    operating_cents: int = 1
    ad_cents: int = 0


def rehearse(sample):
    result = {'scope': 'mock', 'status': 'blocked', 'steps': []}
    steps = result['steps']
    steps.append('tenant')
    if not sample.tenant.strip() or sample.tenant != sample.source_tenant:
        return result

    steps.append('metrics')
    if sample.connected is not True or any(type(n) is not int for n in (sample.visits, sample.installs)):
        return result
    if sample.visits <= 0 or not 0 <= sample.installs <= sample.visits:
        return result

    # Synthetic rule: below 10% conversion, propose an organic listing revision.
    steps.append('strategy')
    result['proposal'] = ('revise_listing' if sample.installs * 10 < sample.visits
                          else 'monitor_listing')

    steps.append('A15')
    planner = sample.gm_context.strip()
    reviewer = sample.review_context.strip()
    if not planner or not reviewer or planner == reviewer or sample.review_allowed is not True:
        return result

    # One simulated operating cent; never draw from advertising funds.
    steps.append('budget')
    if any(type(cents) is not int or cents < 0 for cents in (sample.operating_cents, sample.ad_cents)):
        return result
    if sample.operating_cents < 1:
        return result
    result.update(status='dry_run', projected_operating_cents=1, projected_ad_cents=0)
    return result


if __name__ == '__main__':
    print(json.dumps(rehearse(Sample()), sort_keys=True))
