# D5 post-hoc single-file replication tier - DeepSeek V4.1 Flash (OpenRouter) results

raw_rows=144 successful_rows=144 error_attempts=0 residual_errors=0
variants=24

## whole_file_generic_high
- repeats: [1, 2, 3]
- mean: F1=1.0 F1_ai=1.0 definite TP/FP/FN/TN=15.0/0.0/0.0/9.0 coverage=1.0
- headline repeat 1: TP=15 FP=0 FN=0 TN=9 abstain=0
- flips: {'variants': 24, 'verdict_flips': 0, 'verdict_flip_rate': 0.0, 'positive_flips': 0}
- calls=72 tokens_in=175031 tokens_out=248643 reasoning_tokens=237975 seconds_sum=882.1

## guard_aware_high
- repeats: [1, 2, 3]
- mean: F1=0.8809 F1_ai=0.8711 definite TP/FP/FN/TN=12.3333/0.6667/0.0/8.0 coverage=0.875
- headline repeat 1: TP=13 FP=0 FN=2 TN=9 abstain=2
- flips: {'variants': 24, 'verdict_flips': 3, 'verdict_flip_rate': 0.125, 'positive_flips': 3}
- calls=82 tokens_in=235548 tokens_out=765841 reasoning_tokens=725599 seconds_sum=3382.5

