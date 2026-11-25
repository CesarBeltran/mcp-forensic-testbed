# Tamper-test results (RQ4)

Log: `experiments/EXP-02/custody_full/exp02_custody_full_heads_v1.jsonl`  ·  receipt: `exp02_custody_full_heads_v1.jsonl.receipt.json`

| Scenario | Attacker expected to be caught by | Caught by | Test |
| --- | --- | --- | --- |
| 0  clean (control) | PASS | — (verifies clean) | ok |
| 1  edit a middle line | [1] | [1] chain | ok |
| 2  delete a middle line | [1] | [1] chain | ok |
| 3  reorder two lines | [1] | [1] chain | ok |
| 4  truncate the tail (log only) | [3] | [3] length | ok |
| 5  truncate + rebuild chain | [4] | [4] anchor/signature | ok |
| 6  forge the receipt head | [4] | [4] anchor/signature | ok |

**Battery result:** all scenarios as expected
