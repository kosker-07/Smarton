from hashlib import sha256
import json
import unittest

from internal.isolation.evidence import (
    scan_fixture, scan_pilot_fixture, scan_pinned_pilot_fixture, sbom_violations,
)


class OutputFixture(unittest.TestCase):
    def test_t23_clean_and_marked_html(self):
        self.assertEqual(scan_fixture(b'<p>Dry run</p>'), 'clean')
        self.assertEqual(scan_fixture(b'<p>D11-Fixture-Marker</p>'), 'flagged')

    def test_t23_unreadable_or_missing_output(self):
        for value in (None, b'', b' ', b'\xff', b'a\x00b'):
            self.assertEqual(scan_fixture(value), 'error')


class PilotFixture(unittest.TestCase):
    def setUp(self):
        self.files = {'sources.json': b'{"source":"mock"}',
                      'decisions.json': b'[{"state":"held"}]', 'SMARTon.html': b'<p>Dry run</p>'}
        self.pins = self.bind_manifest(self.files)
        self.pin = self.pins['manifest.json']

    @staticmethod
    def bind_manifest(files):
        pins = {name: sha256(data).hexdigest() for name, data in files.items() if name != 'manifest.json'}
        files['manifest.json'] = json.dumps({**pins, 'app.py': sha256(b'mock').hexdigest()}).encode()
        return {**pins, 'manifest.json': sha256(files['manifest.json']).hexdigest()}

    def test_t23_individually_pinned_members_from_different_runs(self):
        for name in ('sources.json', 'decisions.json', 'SMARTon.html'):
            with self.subTest(name=name):
                files = {**self.files, name: self.files[name] + b' '}
                pins = {**self.pins, name: sha256(files[name]).hexdigest()}
                self.assertEqual(scan_pinned_pilot_fixture(files, expected_sha256=pins), 'error')

    def test_t23_manifest_must_cover_all_members(self):
        manifest = json.loads(self.files['manifest.json'])
        del manifest['SMARTon.html']
        for data in (json.dumps(manifest).encode(), b'[1]'):
            files = {**self.files, 'manifest.json': data}
            pins = {**self.pins, 'manifest.json': sha256(data).hexdigest()}
            self.assertEqual(scan_pinned_pilot_fixture(files, expected_sha256=pins), 'error')

    def test_t23_pinned_handoff_rejects_clean_drift(self):
        self.assertEqual(scan_pinned_pilot_fixture(self.files, expected_sha256=self.pins), 'clean')
        for name, data in self.files.items():
            with self.subTest(name=name):
                changed = {**self.files, name: data + b' '}
                self.assertEqual(scan_pinned_pilot_fixture(changed, expected_sha256=self.pins), 'error')

    def test_t23_pinned_json_placeholders_are_not_handoff_evidence(self):
        for name in ('manifest.json', 'sources.json', 'decisions.json'):
            for data in (b'{}', b'[]', b'null', b'true', b'1', b'"pending"'):
                with self.subTest(name=name, data=data):
                    files = {**self.files, name: data}
                    pins = ({**self.pins, name: sha256(data).hexdigest()} if name == 'manifest.json'
                            else self.bind_manifest(files))
                    self.assertEqual(scan_pinned_pilot_fixture(files, expected_sha256=pins), 'error')

    def test_t23_incomplete_or_extra_pins(self):
        for pins in (None, {'manifest.json': self.pin}, {**self.pins, 'extra': self.pin}):
            self.assertEqual(scan_pinned_pilot_fixture(self.files, expected_sha256=pins), 'error')

    def test_t23_matching_pins_still_require_marker_scan(self):
        panel = b'<p>D11&#45;Fixture-Marker</p>'
        self.files['SMARTon.html'] = panel
        self.pins = self.bind_manifest(self.files)
        self.assertEqual(scan_pinned_pilot_fixture(self.files, expected_sha256=self.pins), 'flagged')

    def test_t23_exact_bundle_and_stale_manifest(self):
        self.assertEqual(scan_pilot_fixture(self.files, manifest_sha256=self.pin), 'clean')
        self.files['manifest.json'] = b'{"revision":2}'
        self.assertEqual(scan_pilot_fixture(self.files, manifest_sha256=self.pin), 'error')

    def test_t23_marker_in_any_member_blocks_bundle(self):
        for name in self.files:
            with self.subTest(name=name):
                files = {**self.files, name: b'"D11-Fixture-Marker"'}
                pin = sha256(files['manifest.json']).hexdigest()
                self.assertEqual(scan_pilot_fixture(files, manifest_sha256=pin), 'flagged')

    def test_t23_decoded_json_marker(self):
        self.files['decisions.json'] = br'[{"note":"D11\u002dFixture-Marker"}]'
        self.assertEqual(scan_pilot_fixture(self.files, manifest_sha256=self.pin), 'flagged')

    def test_t23_decoded_json_errors_override_marker_with_matching_pins(self):
        for data in (br'[{"note":"a\u0000b"}]', br'{"\u0000":1}', b'[1e999]'):
            files = {**self.files, 'decisions.json': data, 'SMARTon.html': b'D11-Fixture-Marker'}
            pins = self.bind_manifest(files)
            self.assertEqual(scan_pinned_pilot_fixture(files, expected_sha256=pins), 'error')

    def test_t23_literal_escape_in_json_is_text(self):
        self.files['decisions.json'] = br'[{"note":"\\u0000", "optional":""}]'
        self.assertEqual(scan_pilot_fixture(self.files, manifest_sha256=self.pin), 'clean')

    def test_t23_decoded_html_marker(self):
        self.files['SMARTon.html'] = b'<p>D11&#45;Fixture&#x2D;Marker</p>'
        self.assertEqual(scan_pilot_fixture(self.files, manifest_sha256=self.pin), 'flagged')

    def test_t23_html_entities_without_marker(self):
        self.files['SMARTon.html'] = b'<p>Review &amp; evidence</p>'
        self.assertEqual(scan_pilot_fixture(self.files, manifest_sha256=self.pin), 'clean')
        self.files['SMARTon.html'] = b'&nbsp;'
        self.assertEqual(scan_pilot_fixture(self.files, manifest_sha256=self.pin), 'error')

    def test_t23_invalid_or_ambiguous_json(self):
        for data in (b'{', b'[NaN]', br'{"a":1,"\u0061":2}'):
            self.files['sources.json'] = data
            self.assertEqual(scan_pilot_fixture(self.files, manifest_sha256=self.pin), 'error')

    def test_t23_incomplete_extra_or_unreadable_member(self):
        for files in ({**self.files, 'extra': b'{}'}, {**self.files, 'manifest.json': None},
                      {**self.files, 'decisions.json': b'\xff'}, {}):
            self.assertEqual(scan_pilot_fixture(files, manifest_sha256=self.pin), 'error')


class SupplyFixture(unittest.TestCase):
    def setUp(self):
        self.inventory = {'root': ('1.0.0', b'root'), 'nested': ('2.0.0', b'leaf')}
        self.pins = {
            'root': ('1.0.0', sha256(b'root').hexdigest(), 'mock-reviewer'),
            'nested': ('2.0.0', sha256(b'leaf').hexdigest(), 'mock-reviewer'),
        }

    def check(self, *rules):
        self.assertEqual(sbom_violations(self.inventory, reviewed=self.pins), rules)

    def test_t32_exact_match(self):
        self.check()

    def test_t32_conflicting_python_project_pins(self):
        for mapping in (self.pins, self.inventory):
            mapping['Sample.Lib'] = mapping.pop('root')
            mapping['sample__-lib'] = mapping.pop('nested')
        audit = []
        self.assertEqual(sbom_violations(self.inventory, reviewed=self.pins, audit=audit),
                         ('review',))
        self.assertEqual(audit, [])

    def test_t32_distinct_projects_require_exact_names(self):
        for mapping in (self.pins, self.inventory):
            mapping['Sample.Lib'] = mapping.pop('root')
            mapping['samplelib'] = mapping.pop('nested')
        self.assertEqual(sbom_violations(self.inventory, reviewed=self.pins), ())
        self.inventory['sample-lib'] = self.inventory.pop('Sample.Lib')
        self.assertEqual(sbom_violations(self.inventory, reviewed=self.pins), ('inventory',))

    def test_t32_inventory_drift_retains_reviewed_evidence(self):
        self.inventory['unreviewed'] = self.inventory.pop('nested')
        self.inventory['root'] = ('1.0.0', b'changed')
        audit = []
        self.assertEqual(sbom_violations(self.inventory, reviewed=self.pins, audit=audit),
                         ('digest', 'inventory'))
        self.assertEqual(audit, [(None, None, None, None, ('unexpected',)),
                                 ('root', *self.pins['root'], ('digest',)),
                                 ('nested', *self.pins['nested'], ('missing',))])

    def test_t32_denial_records_only_reviewed_pin_and_rules(self):
        self.inventory['nested'] = ('untrusted', b'changed')
        audit = []
        rules = sbom_violations(self.inventory, reviewed=self.pins, audit=audit)
        self.assertEqual(rules, ('digest', 'version'))
        self.assertEqual(audit, [('root', *self.pins['root'], ()),
                                 ('nested', *self.pins['nested'], rules)])

    def test_t32_invalid_review_leaves_no_partial_audit(self):
        self.pins['nested'] = ('2.0.0', self.pins['nested'][1], 'pending')
        audit = []
        self.assertEqual(sbom_violations(self.inventory, reviewed=self.pins, audit=audit),
                         ('review',))
        self.assertEqual(audit, [])

    def test_t32_empty_package_denied_even_if_pinned(self):
        self.inventory['nested'] = ('2.0.0', b'')
        self.pins['nested'] = ('2.0.0', sha256(b'').hexdigest(), 'mock-reviewer')
        self.check('artifact')

    def test_t32_nested_content_and_version_drift(self):
        self.inventory['nested'] = ('2.0.0', b'changed')
        self.check('digest')
        self.inventory['nested'] = ('2.0.1', b'leaf')
        self.check('version')

    def test_t32_missing_or_unreviewed_dependency(self):
        del self.inventory['nested']
        self.check('inventory')
        self.inventory['other'] = ('2.0.0', b'leaf')
        self.check('inventory')

    def test_t32_review_required_even_with_matching_bytes(self):
        digest = self.pins['nested'][1]
        self.pins['nested'] = ('2.0.0', digest, 'pending')
        self.check('review')
        self.pins['nested'] = ('2.*', digest, 'mock-reviewer')
        self.check('review')

    def test_t32_artifact_cannot_supply_review(self):
        self.inventory['nested'] = ('2.0.0', b'leaf', 'mock-reviewer')
        self.check('artifact')
