# D4 multi-file held-out results

raw_rows=216 successful_rows=216 error_attempts=0 residual_errors=0
variants=18

## whole_file_generic
- repeat 1: TP=8 FP=3 FN=4 TN=3 abstain=2 parse_error=0
- P=0.7273 R=0.6667 F1=0.6957 MCC=0.1612 F1_ai=0.6957 coverage=0.8889 abstention=0.1111
- selective definite: {'n': 16, 'tp': 8, 'fp': 3, 'fn': 2, 'tn': 3, 'precision': 0.7273, 'recall': 0.8, 'f1': 0.7619}
- mean over 3 repeats: definite TP/FP/FN/TN=6.6667/3.0/1.0/1.6667 abstain V/S=4.3333/1.3333 F1=0.6107 F1_ai=0.5797 MCC_ai=-0.1612 coverage=0.6852
- flips: {'variants': 18, 'verdict_flips': 12, 'verdict_flip_rate': 0.6667, 'positive_flips': 8}
- calls=54 tokens_in=106434 tokens_out=210105 reasoning_tokens=197907 seconds_sum=951.7
- providers: {'deepseek/deepseek-flash': 54} (usage-unreported rows: 0)
- context files: []

## whole_file_with_context
- repeat 1: TP=12 FP=0 FN=0 TN=6 abstain=0 parse_error=0
- P=1.0 R=1.0 F1=1.0 MCC=1.0 F1_ai=1.0 coverage=1.0 abstention=0.0
- selective definite: {'n': 18, 'tp': 12, 'fp': 0, 'fn': 0, 'tn': 6, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0}
- mean over 3 repeats: definite TP/FP/FN/TN=12.0/0.0/0.0/6.0 abstain V/S=0.0/0.0 F1=1.0 F1_ai=1.0 MCC_ai=1.0 coverage=1.0
- flips: {'variants': 18, 'verdict_flips': 0, 'verdict_flip_rate': 0.0, 'positive_flips': 0}
- calls=54 tokens_in=144054 tokens_out=88341 reasoning_tokens=76732 seconds_sum=426.1
- providers: {'deepseek/deepseek-flash': 54} (usage-unreported rows: 0)
- context files: ['corpus/heldout/d4/node_router/job_store.js', 'corpus/heldout/d4/node_router/url_policy.js', 'corpus/heldout/d4/php_dispatcher/job_store.php', 'corpus/heldout/d4/php_dispatcher/url_policy.php', 'corpus/heldout/d4/py_worker/job_store.py', 'corpus/heldout/d4/py_worker/url_policy.py']

## guard_no_context
- repeat 1: TP=5 FP=0 FN=7 TN=6 abstain=13 parse_error=0
- P=1.0 R=0.4167 F1=0.5882 MCC=0.4385 F1_ai=0.4348 coverage=0.2778 abstention=0.7222
- selective definite: {'n': 5, 'tp': 5, 'fp': 0, 'fn': 0, 'tn': 0, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0}
- mean over 3 repeats: definite TP/FP/FN/TN=4.3333/0.0/0.0/0.0 abstain V/S=7.6667/6.0 F1=0.5255 F1_ai=0.3851 MCC_ai=-0.6118 coverage=0.2408
- flips: {'variants': 18, 'verdict_flips': 4, 'verdict_flip_rate': 0.2222, 'positive_flips': 4}
- calls=100 tokens_in=287412 tokens_out=378385 reasoning_tokens=322603 seconds_sum=1563.9
- providers: {'deepseek/deepseek-flash': 54} (usage-unreported rows: 0)
- context files: []

## guard_with_context
- repeat 1: TP=11 FP=0 FN=1 TN=6 abstain=1 parse_error=0
- P=1.0 R=0.9167 F1=0.9565 MCC=0.8864 F1_ai=0.9565 coverage=0.9444 abstention=0.0556
- selective definite: {'n': 17, 'tp': 11, 'fp': 0, 'fn': 0, 'tn': 6, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0}
- mean over 3 repeats: definite TP/FP/FN/TN=11.0/0.0/0.0/6.0 abstain V/S=1.0/0.0 F1=0.9565 F1_ai=0.9565 MCC_ai=0.8864 coverage=0.9444
- flips: {'variants': 18, 'verdict_flips': 0, 'verdict_flip_rate': 0.0, 'positive_flips': 0}
- calls=58 tokens_in=205451 tokens_out=405260 reasoning_tokens=370160 seconds_sum=1631.9
- providers: {'deepseek/deepseek-flash': 54} (usage-unreported rows: 0)
- context files: ['corpus/heldout/d4/node_router/job_store.js', 'corpus/heldout/d4/node_router/url_policy.js', 'corpus/heldout/d4/php_dispatcher/job_store.php', 'corpus/heldout/d4/php_dispatcher/url_policy.php', 'corpus/heldout/d4/py_worker/job_store.py', 'corpus/heldout/d4/py_worker/url_policy.py']

