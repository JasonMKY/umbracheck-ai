"""Exit nonzero on a changed fixture expectation."""

import json

from containcheck.detection import evaluate
from containcheck.fixtures import CASES

result = evaluate()
print(json.dumps(result, indent=2))
if result["matches"] != len(CASES):
    raise SystemExit(1)
