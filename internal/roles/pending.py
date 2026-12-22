"""D10/P06 denial metadata only. No imported workflows or clearance grants."""

from hashlib import sha256
import json
from types import MappingProxyType


# Inventory evidence only; this digest never authorizes a workflow.
MANIFEST_SHA256 = '2cd9347075ecf319aaa5504738a1b5a7effdd0dc23a3b170cd30b14218e9a6e5'


_SOURCES = (
    ('marketing', 'coreyhaines31/marketingskills', '913b9028f33948979784d5fe012f604d42eb9b7c',
     'marketing-plan product-marketing ab-testing competitor-profiling reverse-engineer-marketing '
     'customer-research social content-strategy image video copywriting ad-creative copy-editing '
     'seo-audit aso ai-seo referrals influencer-marketing ads co-marketing attribution analytics'),
    ('agentkits', 'aitytech/agentkits-marketing', '651201edf940a4ce78d36258347835f0bb8f1b9e',
     'researcher social-media copywriter seo-specialist referral-program paid-advertising '
     'analytics-attribution brand-voice-guardian'),
    ('fal', 'fal-ai-community/skills', 'e3419a0ee8942cdd178dcb3aebee9b24e5f34a3f',
     'branded-graphics product-ad-campaign model-routing fal-video-production '
     'storyboard-to-short-film reels-creator localize-and-repurpose'),
    ('higgsfield', 'higgsfield-ai/skills', '27000402070db19d958789d05b3b52b6f4718d7c',
     'higgsfield-brandkit higgsfield-generate'),
)

PENDING = MappingProxyType({
    f'{prefix}-{suffix}': (repo, pin)
    for prefix, repo, pin, names in _SOURCES for suffix in names.split()
})


def audit_pending_manifest(raw):
    """Compare isolated P05 metadata with the denial catalog, without opening drafts."""
    if type(raw) is not bytes or sha256(raw).hexdigest() != MANIFEST_SHA256:
        raise ValueError('Unexpected P05 manifest digest')
    skills = json.loads(raw)['skills']
    if len(skills) != len(PENDING) or {s['name'] for s in skills} != PENDING.keys():
        raise ValueError('Pending inventory mismatch')
    records = []
    for skill in skills:
        source = skill['upstream']
        audit = SkillDenied(skill['name']).audit
        if (skill['review'] != 'pending' or skill['mode'] != 'offline-draft'
                or source['repo'] != audit['repository'] or source['commit'] != audit['upstream_pin']
                or source['rootLicense'] != audit['root_license']):
            raise ValueError('Pending source mismatch')
        records.append(dict(audit, upstream_path=source['path'], roles=tuple(skill['roles'])))
    return records


class SkillDenied(PermissionError):
    """Attach only recognized catalog metadata; never echo an unknown request."""

    def __init__(self, skill):
        super().__init__('No cleared skill')
        self.audit = {'decision': 'DENY', 'reviewer': None, 'reason': 'unknown_skill'}
        if type(skill) is str and skill in PENDING:
            repo, pin = PENDING[skill]
            self.audit.update(skill=skill, repository=repo, upstream_pin=pin,
                              manifest_sha256=MANIFEST_SHA256,
                              root_license='MIT', reason='pending_review',
                              missing=('nested_dependencies', 'rights_and_terms',
                                       'independent_review'))
