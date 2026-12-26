# D4 multi-file held-out results

raw_rows=72 successful_rows=72 error_attempts=0 residual_errors=0
variants=18

## whole_file_generic
- repeat 1: TP=8 FP=3 FN=4 TN=3 abstain=2 parse_error=0
- P=0.7273 R=0.6667 F1=0.6957 MCC=0.1612 coverage=0.8889 abstention=0.1111
- selective definite: {'n': 16, 'tp': 8, 'fp': 3, 'fn': 2, 'tn': 3, 'precision': 0.7273, 'recall': 0.8, 'f1': 0.7619}
- calls=18 tokens_in=35478 tokens_out=56966 reasoning_tokens=52964 seconds_sum=245.8
- providers: {'deepseek/deepseek-flash': 18} (usage-unreported rows: 0)
- context files: []

## whole_file_with_context
- repeat 1: TP=12 FP=0 FN=0 TN=6 abstain=0 parse_error=0
- P=1.0 R=1.0 F1=1.0 MCC=1.0 coverage=1.0 abstention=0.0
- selective definite: {'n': 18, 'tp': 12, 'fp': 0, 'fn': 0, 'tn': 6, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0}
- calls=18 tokens_in=48018 tokens_out=32865 reasoning_tokens=29290 seconds_sum=166.1
- providers: {'deepseek/deepseek-flash': 18} (usage-unreported rows: 0)
- context files: ['corpus/heldout/d4/node_router/job_store.js', 'corpus/heldout/d4/node_router/url_policy.js', 'corpus/heldout/d4/php_dispatcher/job_store.php', 'corpus/heldout/d4/php_dispatcher/url_policy.php', 'corpus/heldout/d4/py_worker/job_store.py', 'corpus/heldout/d4/py_worker/url_policy.py']

## guard_no_context
- repeat 1: TP=5 FP=0 FN=7 TN=6 abstain=13 parse_error=0
- P=1.0 R=0.4167 F1=0.5882 MCC=0.4385 coverage=0.2778 abstention=0.7222
- selective definite: {'n': 5, 'tp': 5, 'fp': 0, 'fn': 0, 'tn': 0, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0}
- calls=34 tokens_in=97700 tokens_out=143980 reasoning_tokens=125533 seconds_sum=568.0
- providers: {'deepseek/deepseek-flash': 18} (usage-unreported rows: 0)
- context files: []

## guard_with_context
- repeat 1: TP=11 FP=0 FN=1 TN=6 abstain=1 parse_error=0
- P=1.0 R=0.9167 F1=0.9565 MCC=0.8864 coverage=0.9444 abstention=0.0556
- selective definite: {'n': 17, 'tp': 11, 'fp': 0, 'fn': 0, 'tn': 6, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0}
- calls=20 tokens_in=70737 tokens_out=136618 reasoning_tokens=124320 seconds_sum=544.9
- providers: {'deepseek/deepseek-flash': 18} (usage-unreported rows: 0)
- context files: ['corpus/heldout/d4/node_router/job_store.js', 'corpus/heldout/d4/node_router/url_policy.js', 'corpus/heldout/d4/php_dispatcher/job_store.php', 'corpus/heldout/d4/php_dispatcher/url_policy.php', 'corpus/heldout/d4/py_worker/job_store.py', 'corpus/heldout/d4/py_worker/url_policy.py']

