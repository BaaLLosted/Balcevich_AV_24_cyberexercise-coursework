import json
import unittest
from pathlib import Path

from app import materialize_attack, load_case_and_catalog
from domain import plan_techniques, check_dependencies


ROOT = Path(__file__).resolve().parents[1]


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.case, _, self.catalog = load_case_and_catalog(ROOT / 'examples/office.json')

    def test_no_unsupported_account_access_in_plan(self):
        plan = plan_techniques(self.case['initial_facts'], self.case['required_outcomes'], self.catalog)
        self.assertNotIn('T1078', plan)
        self.assertEqual(plan[-1], 'T1486')

    def test_wrong_technique_in_description_is_rejected(self):
        plan = ['T1083']
        wrong = {'step_1': {'technique_id': 'T1486', 'action': 'Тест',
                            'prerequisite': 'Тест', 'result': 'Тест', 'mapping_reason': 'Тест'}}
        with self.assertRaises(ValueError):
            materialize_attack(wrong, plan, self.catalog)

    def test_formal_effects_come_from_catalog_not_llm_text(self):
        description = {'step_1': {'technique_id': 'T1083', 'action': 'Искать документы',
                                  'prerequisite': 'Выполнение кода', 'result': 'Найдены файлы',
                                  'mapping_reason': 'Поиск файлов'}}
        attack = materialize_attack(description, ['T1083'], self.catalog)
        self.assertEqual(attack['steps'][0]['provides'], ['files_discovered'])
        self.assertEqual(attack['steps'][0]['action'], description['step_1']['action'])

    def test_rejects_goal_already_present_in_initial_state(self):
        with self.assertRaises(ValueError):
            plan_techniques(['documents_unavailable'], ['documents_unavailable'], self.catalog)

    def test_all_suite_cases_match_expected_reachability(self):
        suite = json.loads((ROOT / 'examples/suite.json').read_text(encoding='utf-8'))
        for entry in suite:
            with self.subTest(case=entry['id']):
                case, _, catalog = load_case_and_catalog(ROOT / 'examples' / entry['file'])
                if not entry['expected_plannable']:
                    with self.assertRaises(ValueError):
                        plan_techniques(case['initial_facts'], case['required_outcomes'], catalog)
                    continue
                plan = plan_techniques(case['initial_facts'], case['required_outcomes'], catalog)
                attack = {'steps': [dict(number=i, technique_id=t, requires=catalog[t]['requires'],
                                        provides=catalog[t]['provides']) for i, t in enumerate(plan, 1)]}
                result = check_dependencies(attack, case['initial_facts'], case['required_outcomes'], catalog)
                self.assertEqual(result['issues'], [])
                self.assertTrue(result['goal_reached'])


if __name__ == '__main__':
    unittest.main()
