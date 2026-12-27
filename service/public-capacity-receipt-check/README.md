# Check Secret PR17's public receipt without the private fixture

From a Secret checkout containing this directory and the PR17 source package:

```sh
python3 -IB service/public-capacity-receipt-check/check_public.py service/relay-inbox-retained-batch-capacity
python3 -IB service/public-capacity-receipt-check/regress.py service/relay-inbox-retained-batch-capacity
```

The input directory must contain the exact published `EXPECTED-COUNTS.json` and `VERIFICATION.json` from Secret main `3f5f30cecb42a0a96227ab05c43d1b94fb8f88bb`. The verifier reuses PR17's pre-run count plan, not an independently invented target; the two input content hashes are pinned. It reads two bounded public files and has no service endpoint or network calls. The regression runner writes only copies of those public JSON files into a disposable temporary directory to test pin refusals.

**What can be checked.** The sanitized counts agree: the baseline of 118 groups/112 queries plus 30 groups/20 queries yields 148 groups/132 queries. Those queries break down as 29 legacy (9 successful), 51 selected (10), 52 batch (12). The seven additional successful selection sizes are 3, 8, 3, 5, 7, 8, 8. The six distinct sizes *reported* overall are 1, 2, 3, 5, 7, 8. The evidence says no external network, no remote service, no current authority, no anchor, no settlement or wallet. The regression changes every scalar in the selected public claims, checks exact JSON types/structure, both file pins and baseline arithmetic. An input or negative test failure exits nonzero; no capability is granted.

**What cannot be checked.** PR17's original `check_capacity_receipt.py` needs the raw runtime `checks` list to count distinct assertions. That list is deliberately absent from the public aggregate. This companion does not manufacture labels, equate the public document's hash with the hash of the raw run, or supply missing private witnesses. It verifies the published aggregate, not the contents of 148 underlying assertions, signature validity, selection root values, a rerun of 132 native queries, performance, live agents or the current state of an inbox. The original checker remains unchanged for those with the original authorized test setup. No additional native run, files from private fixtures, access changes, or Blood/Kaspa connection are required or claimed.
