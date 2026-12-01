import unittest
from app import validate, rule_check, STEP_SCHEMA, REVIEW_SCHEMA


class ValidationTests(unittest.TestCase):
    def test_reports_identical_attacker_and_learning_goals(self):
        issues = rule_check({"attacker_goal": "Обучить участников", "learning_goal": "Обучить участников"},
                            {"steps": []}, {})
        self.assertEqual(len(issues), 1)

    def test_rejects_boolean_score(self):
        value = {"coherence": True, "realism": 4, "educational_usefulness": 4,
                 "issues": [], "conclusion": "Тест",
                 "checks": {"access_consistency": "pass", "goal_reached": "pass",
                            "technique_mapping": "pass"}}
        with self.assertRaises(ValueError):
            validate(value, REVIEW_SCHEMA)

    def test_rejects_missing_content(self):
        with self.assertRaises(ValueError):
            validate({"number": 1, "technique_id": "T1486"}, STEP_SCHEMA)

    def test_reports_unknown_id_and_numbering_and_language(self):
        story = {"opening": "测试"}
        attack = {"steps": [{"number": 2, "technique_id": "T9999"}]}
        errors = rule_check(story, attack, {})
        self.assertEqual(len(errors), 3)


if __name__ == "__main__":
    unittest.main()
