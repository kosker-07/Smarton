import json
import unittest
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace

from internal.auth.snapshots import Grant, Membership, Principal, Response, Snapshot, SnapshotAPI


PATH = '/v1/snapshots/özet/versions/1'
READER = Principal('Lale', 'Okur', True)
OBSERVER = Principal('Çam', 'Gözlemci', True)
GRANT = Grant(frozenset({'snapshot:read'}), True, 300)
KEY = ('Lale', 'Okur', 'metrics')


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.trace = []
        self.requests = []
        self.api = SnapshotAPI(lambda: self.now, grant_trace=self.trace.append,
                               reconnect_trace=self.requests.append)
        for actor, total in [(READER, 12), (OBSERVER, 37)]:
            self.api.memberships[actor.tenant, actor.subject] = Membership('viewer', True)
            self.api.sources[actor.tenant, 'metrics'] = 'verified'
            self.api.grants[actor.tenant, actor.subject, 'metrics'] = GRANT
            self.api.publish(Snapshot(actor.tenant, 'özet', 1, 'metrics', 200, total))

    def get(self, actor=READER, path=PATH, **fields):
        return self.api.handle(actor, 'GET', path, **fields)

    def observed_get(self, actor=READER, path=PATH):
        stores = ('memberships', 'sources', 'grants', '_versions')
        before = {k: deepcopy(getattr(self.api, k)) for k in stores}
        grant = self.api.grants[actor.tenant, actor.subject, 'metrics']
        start = len(self.trace)
        with self.assertNoLogs(level='DEBUG'):
            result = self.get(actor, path)
        changed = [k for k in stores if before[k] != getattr(self.api, k)]
        self.assertEqual(changed, [])
        self.assertEqual(result.headers, {'Cache-Control': 'no-store'})
        if __name__ == '__main__':
            print(json.dumps([self.now, actor.tenant, path, grant.active, sorted(grant.scopes),
                              grant.expires_at, self.trace[start:], result.status, result.body,
                              result.headers, changed], ensure_ascii=False, separators=(',', ':')))
        return result

    def test_t18_mfa_and_membership(self):
        self.assertEqual(self.get(replace(READER, mfa=False)), Response(403))
        self.assertEqual(self.get(replace(READER, tenant='Çam')), Response(403))
        for subject, member in [('Konuk', Membership('guest', True)),
                                ('Eski okur', Membership('viewer', False))]:
            self.api.memberships['Lale', subject] = member
            self.api.grants['Lale', subject, 'metrics'] = GRANT
            self.assertEqual(self.get(replace(READER, subject=subject)), Response(403))

    def test_t18_permission_rechecked_until_reconnected(self):
        self.assertEqual(self.get().status, 200)
        for change in [dict(active=False), dict(expires_at=self.now),
                       dict(scopes=frozenset({'snapshot:read', 'write'})),
                       dict(scopes=frozenset())]:
            self.api.grants[KEY] = replace(GRANT, **change)
            self.assertEqual(self.get(), Response(403))
        self.api.grants[KEY] = GRANT
        self.assertEqual(self.get().status, 200)

    def test_t18_reconnect_trace_only_for_revocation(self):
        self.api.grants[KEY] = replace(GRANT, active=False)
        self.assertEqual(self.observed_get(), Response(403))
        self.assertEqual(self.observed_get(OBSERVER), Response(200, {'name': 'özet', 'version': 1, 'total': 37}))
        self.assertEqual(self.observed_get(), Response(403))
        self.api.grants[KEY] = replace(GRANT, scopes=GRANT.scopes | {'write'})
        self.assertEqual(self.observed_get(), Response(403))
        self.api.grants[KEY] = replace(GRANT, expires_at=400)
        self.assertEqual(self.observed_get(), Response(200, {'name': 'özet', 'version': 1, 'total': 12}))
        self.assertEqual(self.trace, ['RECONNECT_REQUIRED', 'READ_ONLY',
                                      'RECONNECT_REQUIRED', 'DENIED', 'READ_ONLY'])

    def test_t18_requested_reconnect_scopes(self):
        broad = replace(GRANT, scopes=GRANT.scopes | {'write'})
        for grant, decision, expected in [
            (replace(GRANT, active=False), 'RECONNECT_REQUIRED', [['snapshot:read']]),
            (broad, 'DENIED', []),
            (replace(broad, active=False), 'DENIED', []),
            (GRANT, 'READ_ONLY', []),
        ]:
            self.api.grants[KEY] = grant
            self.requests.clear()
            self.trace.clear()
            with self.assertNoLogs(level='DEBUG'):
                result = self.get()
            requested = [sorted(scopes) for scopes in self.requests]
            self.assertEqual(requested, expected)
            self.assertEqual(self.trace, [decision])
            self.assertEqual(self.api.grants[KEY], grant)
            if decision != 'READ_ONLY':
                self.assertEqual(result, Response(403))
            else:
                self.assertEqual(result.status, 200)
            if __name__ == '__main__':
                print(json.dumps([grant.active, sorted(grant.scopes), self.trace, requested,
                                  result.status], separators=(',', ':')))

    def test_t18_no_grant_borrowing_or_logging(self):
        del self.api.grants[KEY]
        self.api.grants['Çam', 'Okur', 'metrics'] = GRANT
        self.api.grants['Lale', 'Okur', 'other'] = GRANT
        with self.assertNoLogs(level='DEBUG'):
            self.assertEqual(self.get(), Response(403))

    def test_t18_no_overrides_or_writes(self):
        self.assertEqual(self.get(tenant='Çam'), Response(400))
        self.assertEqual(self.get(role='viewer'), Response(400))
        self.assertEqual(self.get(path=PATH + '?tenant=Çam'), Response(400))
        self.assertEqual(self.api.handle(READER, 'POST', PATH), Response(405))

    def test_t34_context_switch(self):
        for actor, total in [(READER, 12), (OBSERVER, 37)]:
            result = self.get(actor)
            self.assertEqual(result, Response(200, {'name': 'özet', 'version': 1, 'total': total}))
            self.assertEqual(result.headers['Cache-Control'], 'no-store')
        self.assertEqual(self.get(None), Response(401))

    def test_t34_foreign_version_matches_absent(self):
        self.api.publish(Snapshot('Çam', 'özet', 2, 'metrics', 300, 42))
        self.now = 201
        foreign, absent = PATH[:-1] + '2', PATH[:-1] + '3'
        self.assertEqual(self.observed_get(OBSERVER, foreign),
                         Response(200, {'name': 'özet', 'version': 2, 'total': 42}))
        self.assertEqual(self.observed_get(OBSERVER, absent), Response(404))
        self.assertEqual(self.observed_get(READER, foreign), Response(404))
        self.assertEqual(self.observed_get(READER, absent), Response(404))

    def test_t34_invalid_version(self):
        for value in ['0', '-1', '1.0', '01', '1' * 5000]:
            self.assertEqual(self.get(path=PATH[:-1] + value), Response(400))

    def test_t34_published_keys_are_addressable(self):
        row = Snapshot('Lale', 'özet', 10**19 - 1, 'metrics', 200, 41)
        self.api.publish(row)
        self.assertEqual(self.get(path=PATH[:-1] + str(row.version)).body['total'], 41)
        for invalid in [dict(name='a?b'), dict(name='a/b'), dict(version=10**19),
                        dict(version=True), dict(version=0)]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                replace(row, **invalid)

    def test_t34_local_source_required(self):
        self.api.sources['Çam', 'other'] = 'verified'
        with self.assertRaises(ValueError):
            self.api.publish(Snapshot('Lale', 'özet', 2, 'other', 200, 42))

    def test_t34_immutable_versions(self):
        row = Snapshot('Lale', 'özet', 2, 'metrics', 500, 23)
        self.api.publish(row)
        with self.assertRaises(FrozenInstanceError):
            row.total = 99
        with self.assertRaises(ValueError):
            self.api.publish(replace(row, total=99))
        self.assertEqual(self.get(path=PATH[:-1] + '2').body['total'], 23)
        self.assertEqual(self.get().body['total'], 12)

    def test_t34_expiry_no_fallback(self):
        self.api.publish(Snapshot('Lale', 'özet', 2, 'metrics', 500, 23))
        self.now = 200
        self.assertEqual(self.get(), Response(409, {'status': 'UNKNOWN'}))

    def test_t34_stale_price_with_valid_grant(self):
        self.api.publish(Snapshot('Lale', 'price-cents', 1, 'metrics', 200, 450))
        self.api.publish(Snapshot('Lale', 'price-cents', 2, 'metrics', 250, 500))
        path = '/v1/snapshots/price-cents/versions/1'
        self.now = 199
        self.assertEqual(self.observed_get(path=path),
                         Response(200, {'name': 'price-cents', 'version': 1, 'total': 450}))
        for self.now in (200, 201):
            self.assertEqual(self.observed_get(path=path), Response(409, {'status': 'UNKNOWN'}))
        self.assertEqual(self.trace, ['READ_ONLY'] * 3)

    def test_t34_source_changes(self):
        for state in ['conflicting', 'revoked', 'unconfirmed']:
            self.api.sources['Lale', 'metrics'] = state
            self.assertEqual(self.get(), Response(409, {'status': 'UNKNOWN'}))
            self.assertEqual(self.get(OBSERVER).body['total'], 37)


if __name__ == '__main__':
    unittest.main()
