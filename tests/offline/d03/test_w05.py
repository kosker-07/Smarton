"""Mutate synthetic evidence only; no W02 execution."""

import unittest

from review.offline.w05 import check, expected


class EvidenceTests(unittest.TestCase):
    head = 'b' * 40
    seed = 5103

    def setUp(self):
        self.rows = {
            name: dict(sha=self.head, status=status, total=total, reconnect=reconnect,
                       sanitized=True, external_actions=[], seed=self.seed,
                       unknown=status == 409)
            for name, (status, total, reconnect) in expected(self.seed).items()
        }
        check(self.rows, self.head, self.seed)

    def reject(self, name, **changes):
        rows = {**self.rows, name: {**self.rows[name], **changes}}
        with self.assertRaisesRegex(ValueError, name):
            check(rows, self.head, self.seed)

    def test_wrong_tenant_or_mutated_history(self):
        self.reject('left_v1', total=self.rows['right_v1']['total'])
        self.reject('left_v1_after_append', total=self.rows['left_v2']['total'])
        self.reject('right_missing_v2', total=self.rows['left_v2']['total'])

    def test_expiry_boundary(self):
        self.reject('before_expiry', status=409, total=None, unknown=True)
        self.reject('at_expiry', status=200, total=self.rows['left_v1']['total'], unknown=False)
        self.reject('after_expiry', unknown=False)

    def test_denial_with_residual_data_or_effect(self):
        self.reject('guest', total=0)
        self.reject('excess_scope', sanitized=False)
        self.reject('revoked_permission', reconnect=False)
        self.reject('withdrawn_asset', external_actions=['read'])
        self.reject('conflict', unknown=1)

    def test_incomplete_or_mixed_run(self):
        self.reject('guest', sha='c' * 40)
        self.reject('guest', seed=self.seed + 1)
        del self.rows['guest']
        with self.assertRaises(ValueError):
            check(self.rows, self.head, self.seed)
