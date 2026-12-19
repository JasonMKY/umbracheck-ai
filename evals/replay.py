"""Exit nonzero on a changed fixture expectation."""

import json

from umbracheck_ai.detection import evaluate
from umbracheck_ai.fixtures import CASES

result = evaluate()
print(json.dumps(result, indent=2))
if result["matches"] != len(CASES):
    raise SystemExit(1)
