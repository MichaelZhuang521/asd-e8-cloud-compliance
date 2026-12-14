import unittest
from unittest.mock import patch
import e8


class Evidence(unittest.TestCase):
    def test_states(self):
        for values, expected in [([], e8.UNKNOWN), (['Compliant', 'Exempt'], e8.UNKNOWN),
                                 (['NON_COMPLIANT', 'COMPLIANT'], e8.GAP),
                                 (['Compliant'], e8.OK), (None, e8.ERROR)]:
            self.assertEqual(e8.status(values), expected)

    @patch('e8.query', return_value=[{'complianceState': 'NonCompliant'}])
    def test_azure(self, query):
        cfg = {'subscription': 'sample'}
        rule = '/providers/Microsoft.Authorization/policyDefinitions/test'
        self.assertEqual(e8.status(e8.collect('azure', cfg, rule)), e8.GAP)
        self.assertIn('sample', query.call_args.args[0])

    @patch('e8.query')
    def test_aws(self, query):
        query.return_value = {'ComplianceByConfigRules': [
            {'ConfigRuleName': 'sample', 'Compliance': {'ComplianceType': 'COMPLIANT'}}]}
        self.assertEqual(e8.collect('aws', {'region': 'test'}, 'sample'), ['COMPLIANT'])

    @patch('e8.query', side_effect=TimeoutError)
    def test_partial(self, query):
        rows = e8.assess({'aws': {'region': 'test', 'rules': {'E8': 'sample'}}})
        self.assertEqual(len(rows), 8)
        self.assertEqual(rows[-1]['result'], e8.ERROR)
        self.assertEqual(rows[0]['result'], e8.MANUAL)
