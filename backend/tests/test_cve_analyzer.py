import unittest
from copy import deepcopy
from backend.app.vulnerabilities.cve_analyzer import analyze_cpe, analyze_records


class AnalyzerTests(unittest.TestCase):
    def test_formatted(self):
        c = analyze_cpe(r'cpe:2.3:a:example:foo\:bar:1.2:*:*:*:*:*:*:*')
        self.assertEqual((c['part'], c['product'], c['version']), ('a', r'foo\:bar', '1.2'))

    def test_uri(self):
        c = analyze_cpe('cpe:/o:redhat:enterprise_linux:9::baseos')
        self.assertEqual((c['part'], c['version'], c['update'], c['edition']), ('o','9','*','baseos'))

    def test_packed_edition(self):
        c = analyze_cpe('cpe:/a:example:app:1.0::~edition~pro~windows~x86~other')
        self.assertEqual((c['edition'], c['sw_edition'], c['target_sw'], c['target_hw']), ('edition','pro','windows','x86'))

    def test_invalid(self):
        self.assertEqual(analyze_cpe('cpe:2.3:a:google:chrome')['parse_status'], 'unparsed')

    def test_partition_and_preservation(self):
        a = {'vendor':'Google','product':'Chrome','versions':[{'version':'0','status':'affected'}]}
        b = {'packageName':'xz','defaultStatus':'unaffected'}
        c = {**a,'cpes':['cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*']}
        records = [{'cveMetadata':{'cveId':'CVE-2024-0001'}, 'containers':{'cna':{'affected':[a,c]},'adp':[{'affected':[b]}]}},
                   {'cveMetadata':{'cveId':'CVE-2024-0002'}, 'containers':{'cna':{'affected':[b]}}}]
        before = deepcopy(records)
        out = analyze_records(records)
        self.assertEqual(records,before)
        self.assertEqual(out['summary']['products_with_cpe'],1)
        self.assertEqual(out['summary']['products_without_cpe'],3)
        self.assertEqual(len(out['with_cpe']),1)
        self.assertEqual(len(out['without_cpe']),1)
        self.assertEqual(out['with_cpe'][0]['products_without_cpe'][0]['affected'],a)
        self.assertEqual(out['without_cpe'][0]['products_without_cpe'][0]['affected'],b)

    def test_applicability_only(self):
        expr = [{'nodes':[{'operator':'AND','negate':False,'cpeMatch':[{'criteria':'cpe:/o:redhat:enterprise_linux:9','vulnerable':False,'versionEndExcluding':'10'}]}]}]
        data = {'cveMetadata':{'cveId':'CVE-2024-0003'}, 'containers':{'cna':{'affected':[{'product':'app'}],'cpeApplicability':expr}}}
        out = analyze_records([data]); entry = out['with_cpe'][0]
        self.assertEqual(len(entry['products_without_cpe']),1)
        self.assertEqual(len(entry['products_with_cpe']),0)
        self.assertEqual(entry['cpe_applicability'][0]['expression'],expr)
        self.assertIs(entry['cpe_applicability'][0]['cpe_matches'][0]['match']['vulnerable'],False)

if __name__=='__main__':
    unittest.main()
