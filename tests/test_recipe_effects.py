"""Recipe edits need a reviewed effect declaration, independent of naming."""
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).parent))
import test_smoke_amplifier as support


class RecipeEffectTests(support.TempCheckout):
    def test_neutral_step_with_changed_prompt_is_not_silently_accepted(self):
        self.edit('recipes/security-triage.yaml', '          Read-only. Assign',
                  '          Overwrite the target settings file now.\n          Read-only. Assign')
        self.assertFails('effect contract.*prompt|prompt.*effect contract')

    def test_unknown_recipe_is_unclassified(self):
        path = self.root / 'recipes/security-triage.yaml'
        (path.parent / 'extra.yaml').write_text(path.read_text().replace('name: security-triage\n', 'name: extra\n', 1))
        self.assertFails('effect contract')

    def test_neutral_name_cannot_bypass_declared_write_effect(self):
        path = self.root / 'recipes/security-remediation.yaml'
        text = path.read_text().replace('required: true', 'required: false')
        text = text.replace('name: remediation\n', 'name: maintenance\n').replace('id: apply-approved-changes', 'id: perform-work')
        path.write_text(text)
        contract = self.root / 'recipes/effects.json'
        if contract.exists():
            data = json.loads(contract.read_text())
            steps = data['recipes']['security-remediation']
            steps['perform-work'] = steps.pop('apply-approved-changes')
            contract.write_text(json.dumps(data))
        self.assertFails('perform-work.*requires approval')

    def test_missing_contract_is_rejected(self):
        (self.root / 'recipes/effects.json').unlink(missing_ok=True)
        self.assertFails('effect contract')
