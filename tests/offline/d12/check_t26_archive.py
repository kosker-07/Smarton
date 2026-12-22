"""Check the approved D09 archive in local Git, without executing producer code."""

import json
import re
import subprocess
import sys

from test_t26 import CapturedRun, unique_fields, verify_run


def check(head):
    if not re.fullmatch('[0-9a-f]{40}', head):
        raise ValueError('full D09 commit required')

    def blob(revision, name):
        return subprocess.check_output(['git', 'cat-file', 'blob',
                                        f'{revision}:internal/queue/{name}'])

    producer, archive = CapturedRun.producer, CapturedRun.archive
    index = json.loads(blob(head, 't26-index.json'), object_pairs_hook=unique_fields)
    names = ('t26-f519532.stdout.json', 't26-f519532.run.json')
    if (index['producer_commit'] != producer or index['artifact_commit'] != archive
            or index['raw_role_pair'] != 'internal/queue/' + names[0]
            or index['command_exit_and_raw_digest'] != 'internal/queue/' + names[1]):
        raise ValueError('unreviewed archive reference')

    pair = [blob(head, name) for name in names]
    if pair != [blob(archive, name) for name in names]:
        raise ValueError('D09 archive changed')
    if pair != [CapturedRun.stem.with_suffix(s).read_bytes() for s in ('.json', '.run.json')]:
        raise ValueError('D12 evidence copy differs')
    verify_run(*pair, producer)
    try:
        verify_run(*pair, head)
    except ValueError as error:
        if str(error) != 'GM: missing or stale trace':
            raise
    else:
        raise ValueError('archive incorrectly attributed to current head')
    print(f'T26 synthetic archive matched {producer}; rejected attribution to {head}')


if __name__ == '__main__':
    check(sys.argv[1])
