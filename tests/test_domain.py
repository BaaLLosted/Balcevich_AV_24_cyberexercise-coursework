import json
import unittest
from pathlib import Path

from app import CASE_SCHEMA, validate
from domain import assessment_status, check_dependencies


ROOT = Path(__file__).resolve().parents[1]


class DomainChecks(unittest.TestCase):
    def setUp(self):
        data = json.loads((ROOT / 'data/techniques.json').read_text(encoding='utf-8'))
        self.catalog = {t['id']: t for t in data['techniques']}
        self.initial = ['recipient_address_known', 'email_delivery_available',
                        'local_documents_exist', 'user_can_read_documents', 'user_can_modify_documents']

    def chain(self, identifiers):
        return {'steps': [dict(number=i, technique_id=t,
                               requires=self.catalog[t]['requires'][:],
                               provides=self.catalog[t]['provides'][:])
                          for i, t in enumerate(identifiers, 1)]}

    def check(self, chain, initial=None):
        return check_dependencies(chain, self.initial if initial is None else initial,
                                  ['documents_unavailable'], self.catalog)

    def test_reachable_goal_with_user_permissions(self):
        result = self.check(self.chain(['T1566.001', 'T1204.002', 'T1083', 'T1486']))
        self.assertEqual(result['issues'], [])
        self.assertTrue(result['goal_reached'])

    def test_backdoor_does_not_supply_credentials(self):
        result = self.check(self.chain(['T1566.001', 'T1204.002', 'T1078']))
        self.assertIn('missing_prerequisite', [x['code'] for x in result['issues']])
        self.assertNotIn('authenticated_session', result['final_facts'])

    def test_discovery_cannot_claim_encryption(self):
        chain = self.chain(['T1566.001', 'T1204.002', 'T1083'])
        chain['steps'][-1]['provides'] = ['documents_unavailable']
        result = self.check(chain)
        self.assertIn('contract_mismatch', [x['code'] for x in result['issues']])
        self.assertFalse(result['goal_reached'])

    def test_invalid_step_does_not_enable_following_steps(self):
        result = self.check(self.chain(['T1204.002', 'T1083', 'T1486']))
        self.assertTrue(all(not item['applied'] for item in result['trace']))
        self.assertFalse(result['goal_reached'])

    def test_read_access_is_not_write_access(self):
        initial = [f for f in self.initial if f != 'user_can_modify_documents']
        result = self.check(self.chain(['T1566.001', 'T1204.002', 'T1083', 'T1486']), initial)
        self.assertFalse(result['goal_reached'])

    def test_collection_does_not_achieve_availability_goal(self):
        result = self.check(self.chain(['T1566.001', 'T1204.002', 'T1083', 'T1005']))
        self.assertEqual([x['code'] for x in result['issues']], ['goal_not_reached'])

    def test_high_llm_scores_do_not_override_rule_failures(self):
        review = {'checks': {'access_consistency': 'pass', 'goal_reached': 'pass',
                             'technique_mapping': 'pass'}, 'issues': [],
                  'coherence': 5, 'realism': 5, 'educational_usefulness': 5}
        self.assertEqual(assessment_status(['Missing prerequisite'], review), 'requires_revision')

    def test_llm_failure_requires_human_review_without_hiding_finding(self):
        review = {'checks': {'access_consistency': 'fail', 'goal_reached': 'pass',
                             'technique_mapping': 'pass'},
                  'issues': [{'problem': 'Проверить адрес получателя'}]}
        self.assertEqual(assessment_status([], review), 'needs_manual_review')
        self.assertEqual(len(review['issues']), 1)

    def test_schema_rejects_invented_state_fact(self):
        case = {'organization': 'Тест', 'infrastructure': 'Windows', 'goal': 'Тест',
                'initial_facts': ['admin_access_appeared_by_magic'],
                'required_outcomes': ['documents_unavailable']}
        with self.assertRaises(ValueError):
            validate(case, CASE_SCHEMA)


if __name__ == '__main__':
    unittest.main()
