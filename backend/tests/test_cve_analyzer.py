import csv
import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.app.vulnerabilities.cve_analyzer import analyze_cpe, analyze_records, write_reports


CHROME = 'cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*'
RHEL = 'cpe:/o:redhat:enterprise_linux:9::baseos'


def cve(number, cna=None, adp=None):
    return {
        'cveMetadata': {'cveId': f'CVE-2024-{number:04}'},
        'containers': {'cna': cna or {}, 'adp': adp or []},
    }


def conditions(output):
    for entry in output['cves']:
        for product in entry['products']:
            if 'product_constraints' in product:
                yield product


def pending_products(output):
    for entry in output['cves']:
        for product in entry['products']:
            if 'product_constraints' not in product:
                yield product


class AnalyzerTests(unittest.TestCase):
    def test_formatted(self):
        result = analyze_cpe(r'cpe:2.3:a:example:foo\:bar:1.2:*:*:*:*:*:*:*')
        self.assertEqual((result['part'], result['product'], result['version']),
                         ('a', r'foo\:bar', '1.2'))

    def test_uri(self):
        result = analyze_cpe(RHEL)
        self.assertEqual((result['part'], result['version'], result['update'], result['edition']),
                         ('o', '9', '*', 'baseos'))
        self.assertTrue(all(result[field] == '*' for field in ('language', 'sw_edition', 'target_sw')))

    def test_packed_edition_and_uri_escapes(self):
        result = analyze_cpe('cpe:/a:example:foo%3Abar:1.0::~ed%7eition~pro~windows~x86~%2A')
        self.assertEqual(tuple(result[key] for key in (
            'product', 'edition', 'sw_edition', 'target_sw', 'target_hw', 'other',
        )), (r'foo\:bar', r'ed\~ition', 'pro', 'windows', 'x86', r'\*'))
        self.assertEqual(analyze_cpe('cpe:/a:example:app:%02foo%01%01')['version'], '*foo??')
        self.assertEqual(analyze_cpe(r'cpe:2.3:a:example:app:\*:-:*:*:*:*:*:*')['version'], r'\*')
        self.assertEqual(analyze_cpe('cpe:/a:example:app:-')['version'], '-')
        self.assertEqual(analyze_cpe('cpe:/')['product'], '*')

    def test_invalid(self):
        for raw in (None, '', 'cpe:2.3:a:google:chrome', 'cpe:/a:x:app:%GG',
                    'cpe:/a:x:app:foo%02bar', 'cpe:/o:x:app:1::~too~short',
                    'cpe:2.3:a:x:y:foo*bar:*:*:*:*:*:*:*', 'cpe:2.3:a:x:y:1:*:*:*:*:*:*:\\'):
            with self.subTest(raw=raw):
                result = analyze_cpe(raw)
                self.assertEqual(result['criteria'], raw)
                self.assertEqual(result['parse_status'], 'unparsed')
                self.assertTrue(result['parse_note'])
                self.assertIsNone(result['version'])

    def test_partition_and_preservation(self):
        chrome = {'vendor': 'Google', 'product': 'Chrome', 'versions': [{'version': '0', 'status': 'affected'}]}
        xz = {'packageName': 'xz', 'collectionURL': 'https://example.test/xz',
              'versions': [{'version': '5.6.0', 'status': 'affected'}], 'defaultStatus': 'unaffected'}
        ics = {'vendor': ' Ivanti, Inc. ', 'product': 'ICS / Connect-Secure'}
        records = [cve(1, {'affected': [chrome, {**chrome, 'cpes': [CHROME]}]},
                       [{'affected': [xz]}]), cve(2, {'affected': [ics]})]
        before = deepcopy(records)
        output = analyze_records(records)
        self.assertEqual(records, before)
        self.assertEqual(output['summary']['products_with_cpe'], 1)
        self.assertEqual(output['summary']['products_without_cpe'], 3)
        self.assertEqual(len(output['cves']), 2)
        self.assertEqual(len({entry['cve_id'] for entry in output['cves']}), 2)
        self.assertNotIn('with_cpe', output)
        self.assertNotIn('without_cpe', output)
        self.assertTrue(all(set(entry) == {
            'cve_id', 'cveMetadata', 'input_record_index', 'source_conditions',
            'cpe_applicability', 'products',
        } for entry in output['cves']))
        direct, = conditions(output)
        self.assertEqual(direct['product_identity'], {'part': 'a', 'vendor': 'google', 'product': 'chrome'})
        self.assertEqual(direct['identity_source'], 'cpe')
        self.assertEqual(direct['affected'], {**chrome, 'cpes': [CHROME]})
        mixed = [product for product in output['cves'][0]['products']
                 if 'product_constraints' not in product]
        absent = [product for product in output['cves'][1]['products']
                  if 'product_constraints' not in product]
        self.assertEqual([item['affected'] for item in mixed], [chrome, xz])
        self.assertTrue(all('analysis_status' not in item for item in mixed + absent))
        self.assertEqual(mixed[0]['product_identity'], {'part': None, 'vendor': 'Google', 'product': 'Chrome'})
        self.assertEqual(mixed[1]['product_identity'], dict.fromkeys(('part', 'vendor', 'product')))
        self.assertEqual(mixed[1]['vulnerability_conditions'], {
            'package_name': 'xz', 'collection_url': xz['collectionURL'],
            'versions': [{
                'version_kind': 'exact', 'version_start': '5.6.0', 'start_inclusive': True,
                'version_end': '5.6.0', 'end_inclusive': True, 'version_status': 'affected',
                'version_type': None, 'version_source': 'affected', 'changes': [],
            }],
            'default_status': xz['defaultStatus'],
        })
        self.assertEqual(mixed[1]['sources'][0]['json_path'], 'containers.adp[0].affected[0]')
        self.assertEqual(absent[0]['affected'], ics)
        self.assertEqual(absent[0]['product_identity'], {'part': None, **ics})
        self.assertTrue(all(product['identity_source'] == 'affected' for product in mixed + absent))

    def test_applicability_only_keeps_nested_logic_and_positions(self):
        match = {'criteria': RHEL, 'vulnerable': False, 'versionStartIncluding': '9',
                 'versionStartExcluding': '8', 'versionEndIncluding': '11', 'versionEndExcluding': '10'}
        expression = [{'operator': 'OR', 'nodes': [
            {'operator': 'AND', 'negate': False, 'cpeMatch': [match],
             'children': [{'operator': 'OR', 'negate': True, 'cpeMatch': [match]}]},
        ]}]
        data = cve(3, {'affected': [{'product': 'app', 'versions': [{'version': '1'}]}],
                       'cpeApplicability': expression})
        output = analyze_records([data])
        entry = output['cves'][0]
        condition = next(conditions(output))
        self.assertEqual(condition['product_identity'],
                         {'part': 'o', 'vendor': 'redhat', 'product': 'enterprise_linux'})
        self.assertEqual(condition['identity_source'], 'cpe')
        self.assertEqual(entry['cpe_applicability'][0]['expression'], expression)
        first, second = conditions(output)
        for condition in (first, second):
            vulnerability = condition['vulnerability_conditions']
            self.assertEqual(vulnerability, {
                'applicability_path': 'containers.cna.cpeApplicability', 'vulnerable': False,
                'versions': [{
                    'version_kind': 'unresolved', 'version_start': None, 'start_inclusive': None,
                    'version_end': None, 'end_inclusive': None, 'version_status': None,
                    'version_type': None, 'version_source': 'cpeApplicability', 'changes': [],
                }],
            })
            self.assertEqual(condition['match'], match)
            self.assertNotIn('affected', condition)
            self.assertTrue(condition['duplicate_candidate'])
        self.assertNotEqual(first['sources'][0]['json_path'], second['sources'][0]['json_path'])
        self.assertEqual(output['cves'][0]['products'][-1]['product_identity'],
                         {'part': None, 'vendor': None, 'product': 'app'})

    def test_all_four_evidence_locations(self):
        product = {'cpes': [CHROME], 'versions': [{'version': '12'}]}
        node = {'cpeMatch': [{'criteria': RHEL, 'vulnerable': False}]}
        output = analyze_records([cve(1, {
            'providerMetadata': {'shortName': 'CNA'}, 'affected': [product],
            'cpeApplicability': [node],
        }, [{}, {'providerMetadata': {'shortName': 'ADP'}, 'affected': [product],
                 'cpeApplicability': [node]}])])
        summary = output['summary']
        self.assertEqual(tuple(summary[key] for key in (
            'cna_cpe', 'adp_cpe', 'direct_cpe', 'applicability_cpe',
        )), (2, 2, 2, 2))
        actual = {source['json_path']: (source['provider'], source['affected_index'], source['cpe_source_type'])
                  for condition in conditions(output) for source in condition['sources']}
        self.assertEqual(actual, {
            'containers.cna.affected[0].cpes[0]': ('CNA', 0, 'affected'),
            'containers.cna.cpeApplicability[0].cpeMatch[0].criteria': ('CNA', None, 'cpeApplicability'),
            'containers.adp[1].affected[0].cpes[0]': ('ADP', 0, 'affected'),
            'containers.adp[1].cpeApplicability[0].cpeMatch[0].criteria': ('ADP', None, 'cpeApplicability'),
        })
        self.assertEqual(summary['retained_conditions'], 4)

    def test_identical_conditions_merge_and_preserve_every_source(self):
        product = {'cpes': [CHROME, CHROME], 'product': 'Chrome'}
        output = analyze_records([cve(1, {'affected': [product, product]}, [
            {'providerMetadata': {'shortName': 'ADP'}, 'affected': [product]},
        ])])
        result, = conditions(output)
        self.assertEqual(result['occurrence_count'], 6)
        self.assertEqual(output['summary']['merged_duplicate_conditions'], 5)
        self.assertEqual({source['json_path'] for source in result['sources']}, {
            f'containers.{container}.affected[{affected_index}].cpes[{cpe_index}]'
            for container, affected_index in (('cna', 0), ('cna', 1), ('adp[0]', 0))
            for cpe_index in (0, 1)
        })
        self.assertFalse(result['duplicate_candidate'])

    def test_different_affected_conditions_are_retained(self):
        version = {'version': '1', 'lessThanOrEqual': '3', 'status': 'affected',
                   'versionType': 'rpm', 'changes': [{'at': '2', 'status': 'unaffected'}]}
        product = {'cpes': [RHEL], 'product': 'RHEL', 'versions': [version],
                   'defaultStatus': 'unknown', 'platforms': ['x86'], 'packageName': 'ssh',
                   'collectionURL': 'https://example.test', 'configurations': ['base']}
        variants = [
            {'versions': [{**version, 'lessThanOrEqual': '4'}]},
            {'versions': [{**version, 'versionType': 'custom'}]},
            {'versions': [{**version, 'changes': []}]},
            {'defaultStatus': 'unaffected'}, {'platforms': ['arm']}, {'packageName': 'sshd'},
            {'collectionURL': None}, {'configurations': ['other']}, {'product': 'Other label'},
        ]
        output = analyze_records([cve(1, {'affected': [product, *({**product, **v} for v in variants)]})])
        retained = list(conditions(output))
        self.assertEqual(len(retained), 1 + len(variants))
        self.assertTrue(all(condition['duplicate_candidate'] for condition in retained))
        self.assertEqual(retained[0]['product_constraints']['version'], '9')
        self.assertEqual(retained[0]['vulnerability_conditions']['versions'], [{
            'version_kind': 'range', 'version_start': '1', 'start_inclusive': True,
            'version_end': '3', 'end_inclusive': True, 'version_status': 'affected',
            'version_type': 'rpm', 'version_source': 'affected', 'changes': version['changes'],
        }])

    def test_affected_version_special_values(self):
        url = 'https://example.test/releases'
        cases = [
            ({'version': 'aLL'}, ('all', None, None, None, None)),
            ({'version': 'various'}, ('unresolved', 'various', True, None, None)),
            ({'version': url}, ('unresolved', url, True, None, None)),
            ({'version': '0', 'lessThan': url}, ('unresolved', '0', True, url, False)),
            ({'version': '22.6R1', 'lessThanOrEqual': '22.6R1'},
             ('exact', '22.6R1', True, '22.6R1', True)),
            ({'version': '1.3.2', 'lessThan': '1.3.2'}, ('unresolved', '1.3.2', True, '1.3.2', False)),
            ({'version': '0:8.7p1-12.el9_0.1', 'lessThan': '*'},
             ('range', '0:8.7p1-12.el9_0.1', True, None, None)),
            ({'version': '3.13.0a1', 'lessThan': '3.13.0rc2'}, ('range', '3.13.0a1', True, '3.13.0rc2', False)),
            ({'version': '1', 'lessThan': '2', 'lessThanOrEqual': '3'},
             ('unresolved', '1', True, None, None)),
            ({'version': 1}, ('unresolved', None, None, None, None)),
        ]
        product = {'versions': [record for record, _ in cases]}
        output = analyze_records([cve(1, {'affected': [product, {'cpes': [RHEL]}]})])
        pending, = pending_products(output)
        self.assertEqual(pending['affected'], product)
        versions = pending['vulnerability_conditions']['versions']
        self.assertEqual(len(versions), len(cases))
        fields = ('version_kind', 'version_start', 'start_inclusive', 'version_end', 'end_inclusive')
        for version, (record, expected) in zip(versions, cases):
            with self.subTest(record=record):
                self.assertEqual(tuple(version[field] for field in fields), expected)
        direct, = conditions(output)
        self.assertEqual(direct['product_constraints']['version'], '9')
        self.assertEqual(direct['vulnerability_conditions'], {'versions': [], 'default_status': None})

    def test_applicability_version_boundaries_and_cpe_tokens(self):
        url = 'https://example.test/releases'
        cases = [
            (CHROME, {'versionStartExcluding': '0'}, ('range', '0', False, None, None)),
            (CHROME, {'versionEndIncluding': '2'}, ('range', None, None, '2', True)),
            (CHROME, {'versionEndExcluding': url}, ('unresolved', None, None, url, False)),
            (CHROME, {'versionStartIncluding': '0', 'versionEndExcluding': '*'},
             ('range', '0', True, None, None)),
            (CHROME, {'versionStartExcluding': '2', 'versionEndIncluding': '2'},
             ('unresolved', '2', False, '2', True)),
            (CHROME, {}, ('all', None, None, None, None)),
            (CHROME, {'versionEndIncluding': '*'}, ('all', None, None, None, None)),
            (RHEL, {}, ('exact', '9', True, '9', True)),
            (RHEL, {'versionEndExcluding': '9'}, ('unresolved', None, None, '9', False)),
            ('cpe:/o:redhat:enterprise_linux:-', {}, ('unresolved', '-', None, None, None)),
            ('bad', {'versionStartIncluding': '0'}, ('unresolved', '0', True, None, None)),
        ]
        fields = ('version_kind', 'version_start', 'start_inclusive', 'version_end', 'end_inclusive')
        for criteria, bounds, expected in cases:
            with self.subTest(criteria=criteria, bounds=bounds):
                match = {'criteria': criteria, 'vulnerable': True, **bounds}
                output = analyze_records([cve(1, {'cpeApplicability': [{'cpeMatch': [match]}]})])
                condition, = conditions(output)
                rule, = condition['vulnerability_conditions']['versions']
                self.assertEqual(tuple(rule[field] for field in fields), expected)
                self.assertEqual(rule['version_status'], 'affected')
                self.assertIsNone(rule['version_type'])
                self.assertEqual(condition['match'], match)

    def test_container_configurations_prevent_merging(self):
        product = {'cpes': [CHROME]}
        output = analyze_records([cve(1, {'affected': [product], 'configurations': ['first']}, [
            {'affected': [product], 'configurations': ['second']},
        ])])
        self.assertEqual([c['vulnerability_conditions']['container_configurations']
                          for c in conditions(output)], [['first'], ['second']])
        self.assertEqual(output['summary']['merged_duplicate_conditions'], 0)

    def test_families_across_versions_bindings_and_cves(self):
        other_version = 'cpe:2.3:o:redhat:enterprise_linux:10:-:*:*:*:*:*:*'
        same_version = 'cpe:2.3:o:redhat:enterprise_linux:9:*:baseos:*:*:*:*:*'
        output = analyze_records([
            cve(1, {'affected': [{'cpes': [RHEL, other_version, same_version]}]}),
            cve(2, {'affected': [{'cpes': [RHEL]}]}),
        ])
        self.assertEqual(output['summary']['product_families'], 1)
        self.assertEqual(output['summary']['unique_cve_cpe_pairs'], 4)
        self.assertEqual(output['summary']['unique_cpe_strings'], 3)
        self.assertEqual(output['summary']['merged_duplicate_conditions'], 0)
        self.assertEqual([entry['cve_id'] for entry in output['cves']], ['CVE-2024-0001', 'CVE-2024-0002'])
        first_conditions = [product for product in output['cves'][0]['products']
                            if 'product_constraints' in product]
        self.assertEqual(first_conditions[0]['product_identity'],
                         {'part': 'o', 'vendor': 'redhat', 'product': 'enterprise_linux'})
        self.assertEqual([condition['product_constraints']['update'] for condition in first_conditions],
                         ['*', '-', '*'])

    def test_unknown_identities_and_invalid_evidence_are_preserved(self):
        wildcard = 'cpe:2.3:a:google:chr*:*:*:*:*:*:*:*:*'
        literal = r'cpe:2.3:a:google:\*:*:*:*:*:*:*:*:*'
        output = analyze_records([cve(1, {'affected': [
            {'cpes': [wildcard, wildcard, literal, None]},
            {'cpes': ['bad', None], 'vendor': 'Original Vendor'},
            {'cpes': None}, {'cpes': []}, {'cpes': CHROME},
        ], 'cpeApplicability': [{'cpeMatch': [{'criteria': None}]}]})])
        entry = output['cves'][0]
        condition_list = list(conditions(output))
        self.assertEqual(condition_list[0]['product_identity']['product'], r'\*')
        self.assertEqual(output['summary']['product_families'], 1)
        self.assertEqual(output['summary']['unparsed_cpe'], 5)
        self.assertEqual(output['summary']['products_without_cpe'], 2)
        self.assertEqual(output['summary']['products_without_usable_direct_cpe'], 4)
        merged, = (c for c in condition_list if c['cpe_raw'] == wildcard)
        self.assertEqual(merged['occurrence_count'], len(merged['sources']))
        self.assertNotIn('pending_products', output['summary'])
        self.assertTrue(all(
            'analysis_status' not in product
            for entry in output['cves'] for product in entry['products']
        ))
        invalid, = (c for c in condition_list if c['cpe_raw'] == 'bad')
        self.assertEqual(invalid['parse_error'], 'unknown CPE binding')
        self.assertEqual(invalid['sources'][0]['json_path'], 'containers.cna.affected[1].cpes[0]')
        self.assertEqual(invalid['product_identity'], {'part': None, 'vendor': 'Original Vendor', 'product': None})
        self.assertEqual(invalid['identity_source'], 'affected')
        pending = next(pending_products(output))
        self.assertNotIn('analysis_status', pending)
        self.assertEqual(pending['product_identity'], invalid['product_identity'])
        self.assertEqual(pending['identity_source'], 'affected')
        malformed, = (c for c in condition_list if c['cpe_raw'] == CHROME)
        self.assertEqual(malformed['parse_error'], 'expected cpes array')
        self.assertEqual(malformed['parse_status'], 'unparsed')
        self.assertEqual(malformed['product_identity'], dict.fromkeys(('part', 'vendor', 'product')))
        applicability, = (c for c in condition_list
                          if c['sources'][0]['cpe_source_type'] == 'cpeApplicability')
        self.assertEqual(applicability['match'], {'criteria': None})
        self.assertEqual(applicability['parse_error'], 'not a string')
        self.assertEqual(applicability['sources'][0]['json_path'],
                         'containers.cna.cpeApplicability[0].cpeMatch[0].criteria')
        self.assertEqual(applicability['product_identity'], dict.fromkeys(('part', 'vendor', 'product')))
        self.assertIsNone(applicability['identity_source'])

    def test_family_grouping_preserves_cpe_identity_spelling(self):
        output = analyze_records([cve(1, {'affected': [{'cpes': [
            CHROME.replace('google:chrome', 'Google:Chrome'), CHROME,
        ]}]})])
        first, second = conditions(output)
        self.assertEqual(first['product_identity'], {'part': 'a', 'vendor': 'Google', 'product': 'Chrome'})
        self.assertEqual(second['product_identity'], {'part': 'a', 'vendor': 'google', 'product': 'chrome'})
        self.assertEqual(output['summary']['product_families'], 1)

    def test_logical_cpe_values_stay_distinct_from_unknown_affected_fields(self):
        raw = 'cpe:2.3:*:-:*:*:*:*:*:*:*:*:*'
        output = analyze_records([cve(1, {'affected': [
            {'cpes': [raw], 'vendor': 'Ignored', 'product': 'Ignored'}, {'vendor': None},
        ]})])
        condition, = conditions(output)
        pending, = pending_products(output)
        self.assertEqual(condition['product_identity'], {'part': '*', 'vendor': '-', 'product': '*'})
        self.assertEqual(condition['identity_source'], 'cpe')
        self.assertEqual(pending['product_identity'], dict.fromkeys(('part', 'vendor', 'product')))
        self.assertEqual(pending['identity_source'], 'affected')

    def test_csv_agrees_with_json_and_preserves_empty_cpe_fields(self):
        product = {'cpes': [RHEL], 'vendor': '紅帽', 'product': 'RHEL',
                   'versions': [{'version': '0:8.7', 'versionType': 'rpm'},
                                {'version': '0', 'lessThan': '8.8'}], 'platforms': ['x86']}
        output = analyze_records([cve(1, {'affected': [product, product, {'product': '待確認'}]})])
        with TemporaryDirectory() as directory:
            json_path, csv_path = (Path(directory) / f'report.{ext}' for ext in ('json', 'csv'))
            write_reports(output, json_path, csv_path)
            stored = json.loads(json_path.read_text(encoding='utf-8'))
            self.assertEqual(stored, output)
            self.assertTrue(csv_path.read_bytes().startswith(b'\xef\xbb\xbf'))
            with csv_path.open(encoding='utf-8-sig', newline='') as file:
                retained, second, pending = csv.DictReader(file)
        condition, = conditions(stored)
        family, = conditions(stored)
        pending_product, = pending_products(stored)
        for row, identity_record in ((retained, family), (pending, pending_product)):
            self.assertEqual({key: row[key] for key in ('part', 'vendor', 'product')}, {
                key: value if value is not None else ''
                for key, value in identity_record['product_identity'].items()
            })
            self.assertEqual(row['identity_source'], identity_record['identity_source'])
        self.assertEqual(retained['cpe_raw'], condition['cpe_raw'])
        self.assertEqual(retained['cpe_version'], '9')
        self.assertEqual(retained['affected_vendor'], '紅帽')
        self.assertEqual((retained['condition_index'], second['condition_index'], pending['condition_index']),
                         ('0', '0', '1'))
        self.assertEqual((retained['version_index'], second['version_index'], pending['version_index']),
                         ('0', '1', ''))
        self.assertEqual(retained['version_start'], '0:8.7')
        self.assertEqual(retained['version_type'], 'rpm')
        self.assertEqual(retained['changes'], '[]')
        self.assertEqual((second['version_start'], second['end_inclusive']), ('0', 'false'))
        self.assertEqual((pending['version_kind'], pending['version_start'], pending['changes']), ('', '', ''))
        self.assertEqual(json.loads(retained['sources']), condition['sources'])
        self.assertEqual(int(retained['occurrence_count']), condition['occurrence_count'])
        self.assertEqual(pending['affected_product'], '待確認')
        self.assertEqual(retained['affected_product'], 'RHEL')
        self.assertEqual((pending['cpe_raw'], pending['cpe_version'], pending['parse_status']), ('', '', ''))
        self.assertNotIn('analysis_status', retained)
        self.assertNotIn('analysis_status', pending)


if __name__ == '__main__':
    unittest.main()
