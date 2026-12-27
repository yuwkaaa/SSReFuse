# D5 independent single-file held-out tier

Probe ok=True variants=24 vulnerable=15 safe=9 with_line_span=24.
DeepSeek rows=144 errors=0 residual=0; Qwen rows=144 errors=0 residual=0.

## Static baselines

- Always-positive (N=24): TP=15 FP=9 FN=0 TN=0 P=0.6250 R=1.0000 F1=0.7692 MCC=0.0000
- Semgrep upstream (N=24): TP=9 FP=5 FN=6 TN=4 P=0.6429 R=0.6000 F1=0.6207 MCC=0.0436
- Custom static inventory (N=24): TP=15 FP=9 FN=0 TN=0 P=0.6250 R=1.0000 F1=0.7692 MCC=0.0000
- Custom taint analysis (N=24): TP=13 FP=9 FN=2 TN=0 P=0.5909 R=0.8667 F1=0.7027 MCC=-0.2335
- CodeQL (Python) (N=8): TP=4 FP=2 FN=1 TN=1 P=0.6667 R=0.8000 F1=0.7273 MCC=0.1491
- CodeQL (JS, out-of-box) (N=8): TP=0 FP=0 FN=5 TN=3 P= R=0.0000 F1=0.0000 MCC=0.0000
- CodeQL (JS, custom model) (N=8): TP=5 FP=2 FN=0 TN=1 P=0.7143 R=1.0000 F1=0.8333 MCC=0.4880
- Psalm 7.51.1 (PHP) (N=8): TP=4 FP=2 FN=1 TN=1 P=0.6667 R=0.8000 F1=0.7273 MCC=0.1491

## LLM arms (three cache-disabled repeats per arm)

- Whole-file generic (mean 3): definite TP=15.0000 FP=0.0000 FN=0.0000 TN=9.0000 abstain V/S=0.0000/0.0000 F1=1.0000 F1_ai=1.0000 coverage=1.0000
- Guard-aware (mean 3): definite TP=12.3333 FP=0.6667 FN=0.0000 TN=8.0000 abstain V/S=2.6667/0.3333 F1=0.8809 F1_ai=0.8711 coverage=0.8750
- Qwen-on whole-file (mean 3): definite TP=14.6667 FP=0.0000 FN=0.3333 TN=9.0000 abstain V/S=0.0000/0.0000 F1=0.9885 F1_ai=0.9885 coverage=1.0000
- Qwen-on guard-aware (mean 3): definite TP=14.6667 FP=0.3333 FN=0.0000 TN=8.3333 abstain V/S=0.3333/0.3333 F1=0.9777 F1_ai=0.9677 coverage=0.9722
- DeepSeek V4.1 Flash whole-file: per-repeat F1 1.000/1.000/1.000; flips=0/24; calls=72 tokens_in=175031 tokens_out=248643 reasoning_tokens=237975 seconds_sum=882.1
- DeepSeek V4.1 Flash guard-aware: per-repeat F1 0.929/0.857/0.857; flips=3/24; calls=82 tokens_in=235548 tokens_out=765841 reasoning_tokens=725599 seconds_sum=3382.5
- Qwen4-35B-A3B whole-file: per-repeat F1 1.000/0.966/1.000; flips=1/24; calls=72 tokens_in=211580 tokens_out=129490 reasoning_tokens=105877 seconds_sum=531.8
- Qwen4-35B-A3B guard-aware: per-repeat F1 0.966/0.968/1.000; flips=3/24; calls=80 tokens_in=250716 tokens_out=865173 reasoning_tokens=799598 seconds_sum=3288.1

## Overlap

Identifier 5-token shingle containment of D5 route files vs earlier tiers:

- python: shingles=465 vs D1=0.2688 vs D2=0.4645 vs D4=0.3419
- javascript: shingles=659 vs D1=0.3126 vs D2=0.5979 vs D4=0.5508
- php: shingles=544 vs D1=0.0423 vs D2=0.4118 vs D4=0.3529

Sign conventions: F1 treats abstention as no alert; F1_ai treats every abstention as an error. Counts are per-repeat means for LLM rows.
