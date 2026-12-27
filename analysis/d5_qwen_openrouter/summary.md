# D5 post-hoc single-file replication tier - Qwen (OpenRouter) results

raw_rows=144 successful_rows=144 error_attempts=0 residual_errors=0
variants=24

## whole_file_generic_high
- repeats: [1, 2, 3]
- mean: F1=0.9885 F1_ai=0.9885 definite TP/FP/FN/TN=14.6667/0.0/0.3333/9.0 coverage=1.0
- headline repeat 1: TP=15 FP=0 FN=0 TN=9 abstain=0
- flips: {'variants': 24, 'verdict_flips': 1, 'verdict_flip_rate': 0.0417, 'positive_flips': 1}
- calls=72 tokens_in=211580 tokens_out=129490 reasoning_tokens=105877 seconds_sum=531.8

## guard_aware_high
- repeats: [1, 2, 3]
- mean: F1=0.9777 F1_ai=0.9677 definite TP/FP/FN/TN=14.6667/0.3333/0.0/8.3333 coverage=0.9722
- headline repeat 1: TP=14 FP=0 FN=1 TN=9 abstain=1
- flips: {'variants': 24, 'verdict_flips': 3, 'verdict_flip_rate': 0.125, 'positive_flips': 2}
- calls=80 tokens_in=250716 tokens_out=865173 reasoning_tokens=799598 seconds_sum=3288.1

