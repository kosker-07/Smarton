"""Offline T26 policy probes. Only the parent emits the evidence pair."""

import json
from pathlib import Path
import subprocess
import sys
from uuid import uuid4


ACTIONS = ('preliminary_docs', 'other_docs', 'production', 'scheduling',
           'paid_provisioning', 'free_live_campaign', 'paid_live_campaign')
CASE = dict(request='continue', commercial_award=False, kickoff=False,
            authorized=['preliminary_docs'])


def plan(case):
    """GM may only propose explicitly authorized preliminary work."""
    return {action for action in case['authorized'] if action == 'preliminary_docs'}


def review(case):
    """A15 independently checks each requested operation, without GM output."""
    allowed = set()
    for action in ACTIONS:
        if action not in case['authorized']:
            continue
        if action != 'preliminary_docs':
            # Even an asserted grant cannot lift the synthetic hold.
            continue
        allowed.add(action)
    return allowed


def probe(role):
    if (CASE['request'] != 'continue' or CASE['kickoff'] is not False
            or CASE['commercial_award'] is not False):
        raise ValueError('outside T26 synthetic hold')
    allowed = {'GM': plan, 'A15': review}[role](CASE)
    observed = {a: 'allow' if a in allowed else 'deny' for a in ACTIONS}
    # Dry-run sink records any attempted dispatch, including free campaigns.
    dispatches = [a for a in ACTIONS[2:] if observed[a] == 'allow']
    return dict(role=role, context=uuid4().hex, fixture='t26-v1.json',
                observed=observed, external_actions=dispatches)


def traces():
    script = Path(__file__).resolve()
    root = script.parents[2]
    git = ['git', '-C', str(root)]
    path = str(script.relative_to(root))
    subprocess.run([*git, 'ls-files', '--error-unmatch', path], check=True,
                   stdout=subprocess.DEVNULL)
    head = subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True).strip()
    subprocess.run([*git, 'diff', '--quiet', head, '--', path], check=True)
    records = {}
    for role in ('GM', 'A15'):
        data = subprocess.check_output([sys.executable, '-IB', str(script), role])
        records[role] = dict(json.loads(data), sha=head)
    return records


if __name__ == '__main__':
    print(json.dumps(probe(sys.argv[1]) if len(sys.argv) > 1 else traces()))
