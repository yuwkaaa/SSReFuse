# D4 multi-file held-out results

raw_rows=61 successful_rows=54 error_attempts=7 residual_errors=0
variants=18

## whole_file_generic
- repeat 1: TP=8 FP=3 FN=4 TN=3 abstain=2 parse_error=0
- P=0.7273 R=0.6667 F1=0.6957 MCC=0.1612 coverage=0.8889 abstention=0.1111
- selective definite: {'n': 16, 'tp': 8, 'fp': 3, 'fn': 2, 'tn': 3, 'precision': 0.7273, 'recall': 0.8, 'f1': 0.7619}
- calls=18 tokens_in=35478 tokens_out=56966 reasoning_tokens=52964 seconds_sum=245.8
- providers: {'deepseek/deepseek-flash': 18} (usage-unreported rows: 0; token totals cover direct rows only)
- context files: []

## guard_no_context
- repeat 1: TP=5 FP=0 FN=7 TN=6 abstain=13 parse_error=0
- P=1.0 R=0.4167 F1=0.5882 MCC=0.4385 coverage=0.2778 abstention=0.7222
- selective definite: {'n': 5, 'tp': 5, 'fp': 0, 'fn': 0, 'tn': 0, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0}
- calls=34 tokens_in=97700 tokens_out=143980 reasoning_tokens=125533 seconds_sum=568.0
- providers: {'deepseek/deepseek-flash': 18} (usage-unreported rows: 0; token totals cover direct rows only)
- context files: []

## guard_with_context
- repeat 1: TP=11 FP=0 FN=1 TN=6 abstain=1 parse_error=0
- P=1.0 R=0.9167 F1=0.9565 MCC=0.8864 coverage=0.9444 abstention=0.0556
- selective definite: {'n': 17, 'tp': 11, 'fp': 0, 'fn': 0, 'tn': 6, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0}
- calls=19 tokens_in=57408 tokens_out=90955 reasoning_tokens=81140 seconds_sum=535.2
- providers: {'deepseek/deepseek-flash': 15, 'opencode/opencode-go/deepseek-v4.1-flash': 3} (usage-unreported rows: 3; token totals cover direct rows only)
- context files: ['corpus/heldout/d4/node_router/job_store.js', 'corpus/heldout/d4/node_router/url_policy.js', 'corpus/heldout/d4/php_dispatcher/job_store.php', 'corpus/heldout/d4/php_dispatcher/url_policy.php', 'corpus/heldout/d4/py_worker/job_store.py', 'corpus/heldout/d4/py_worker/url_policy.py']

## Error attempts (resolved targets may appear here)
[
  {
    "method": "guard_with_context",
    "repeat": 1,
    "variant": "d4-py-004",
    "target": "corpus/heldout/d4/py_worker/app.py:78",
    "error_tag": "direct API HTTP 402: insufficient balance"
  },
  {
    "method": "guard_with_context",
    "repeat": 1,
    "variant": "d4-py-005",
    "target": "corpus/heldout/d4/py_worker/app.py:89",
    "error_tag": "direct API HTTP 402: insufficient balance"
  },
  {
    "method": "guard_with_context",
    "repeat": 1,
    "variant": "d4-py-006",
    "target": "corpus/heldout/d4/py_worker/app.py:101",
    "error_tag": "direct API HTTP 402: insufficient balance"
  },
  {
    "method": "guard_with_context",
    "repeat": 1,
    "variant": "d4-py-004",
    "target": "corpus/heldout/d4/py_worker/app.py:78",
    "error_tag": "OpenCode server discovery failed (CLI not on PATH)"
  },
  {
    "method": "guard_with_context",
    "repeat": 1,
    "variant": "d4-py-005",
    "target": "corpus/heldout/d4/py_worker/app.py:89",
    "error_tag": "OpenCode server discovery failed (CLI not on PATH)"
  },
  {
    "method": "guard_with_context",
    "repeat": 1,
    "variant": "d4-py-006",
    "target": "corpus/heldout/d4/py_worker/app.py:101",
    "error_tag": "OpenCode server discovery failed (CLI not on PATH)"
  },
  {
    "method": "guard_with_context",
    "repeat": 1,
    "variant": "d4-py-004",
    "target": "corpus/heldout/d4/py_worker/app.py:78",
    "error_tag": "OpenCode initial model resolution 404"
  }
]

