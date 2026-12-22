"""Read the first pilot review bundle as data only. No candidate execution."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from test_manifest import check_manifest


# Board revisions for comparison, never substitutes for sources.json pins.
HEADS = {
    'D02': '726bd06c7699839d89c51642d899fb14a2a0adc7',
    'D04': '972e6c1b1bd139b837e9b44ee2ffd7e2a4fdf54a',
    'D05': '463dce28b75b9813ffff8f3bd56c32a5ec979a20',
    'D06': '6f6cb209214ba8b3123a8670dee60a220688440a',
    'D07': 'a0cdce11d130bc54c0e4a8db1b1704286d846055',
    'D08': 'b71e2409380d182679ba3e8b5ccd882cbfae9ebc',
    'D09': '1449cceb739d4f548be20a017d57e114fe49b263',
}


def check(root):
    raw = (root / 'manifest.json').read_bytes()
    print('Manifest:', check_manifest(raw))
    manifest = json.loads(raw)

    def verify(name, data):
        if sha256(data).hexdigest() != manifest[name]:
            raise ValueError(f'digest mismatch: {name}')
        return data

    for name in ('engine.py', 'reviewer.py'):
        verify(name, (root / (name + '.txt')).read_bytes())
    sources = json.loads(verify('sources.json', (root / 'sources.json').read_bytes()))
    cases = json.loads(verify('decisions.json', (root / 'decisions.json').read_bytes()))
    for worker, (pin, paths) in sources.items():
        for path in paths:
            name = 'internal/' + path
            pinned, current = (subprocess.check_output(['git', 'cat-file', 'blob',
                                                       f'{ref}:{name}'])
                               for ref in (pin, HEADS[worker]))
            verify(name, pinned)
            print(worker, pin, path, 'same' if pinned == current else 'changed')

    stages = ['access', 'metrics', 'strategy', 'review', 'budget']
    ready = ['ALLOW', 'READY', 'GPT_DRAFT', 'A15_PASS', 'ALLOW']
    stops = {'organic': ready, 'fallback': ready, 'access': ['DENY'],
             'expired': ready[:1] + ['RECONNECT'], 'unknown': ready[:2] + ['UNAVAILABLE'],
             'rejected': ready[:3] + ['REJECTED'], 'ads': ready[:4] + ['BLOCK']}
    if cases.keys() != stops.keys():
        raise ValueError('unexpected case inventory')
    for case, expected in stops.items():
        row = cases[case]
        routes = ['gpt-primary'] if len(expected) >= 3 else []
        if case == 'fallback':
            routes.append('gpt-fallback')
        if (row['scenario'] != case or row['simulation'] is not True
                or row['decisions'] != dict(zip(stages, expected))
                or row['routes'] != routes or row['externalActions'] != []
                or row['status'] != ('DRY_RUN_READY' if expected == ready else 'BLOCKED')):
            raise ValueError(f'unexpected archived decision: {case}')
        print(case, row['status'], *row['decisions'].values())


if __name__ == '__main__':
    check(Path(sys.argv[1]))
