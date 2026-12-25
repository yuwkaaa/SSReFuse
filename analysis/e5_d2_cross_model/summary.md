# Full-D2 Qwen run summary

raw_rows=72 error_rows=0 residual_errors=0

## guard_aware_high
{
  "n": 36,
  "tp": 23,
  "fp": 4,
  "fn": 1,
  "tn": 8,
  "abstain": 1,
  "precision": 0.8519,
  "recall": 0.9583,
  "f1": 0.902,
  "coverage": 0.9722,
  "per_lang": {
    "javascript": {
      "tp": 7,
      "tn": 3,
      "abstain": 1,
      "fp": 1
    },
    "php": {
      "tp": 8,
      "tn": 2,
      "fp": 2
    },
    "python": {
      "tp": 8,
      "tn": 3,
      "fp": 1
    }
  },
  "calls": 38,
  "tokens_in": 117638,
  "tokens_out": 22465,
  "reasoning_tokens": 0,
  "seconds_sum": 4072.3,
  "repeats": [
    1
  ]
}

## whole_file_generic_high
{
  "n": 36,
  "tp": 23,
  "fp": 0,
  "fn": 1,
  "tn": 12,
  "abstain": 0,
  "precision": 1.0,
  "recall": 0.9583,
  "f1": 0.9787,
  "coverage": 1.0,
  "per_lang": {
    "javascript": {
      "tp": 7,
      "tn": 4,
      "fn": 1
    },
    "php": {
      "tp": 8,
      "tn": 4
    },
    "python": {
      "tp": 8,
      "tn": 4
    }
  },
  "calls": 36,
  "tokens_in": 142391,
  "tokens_out": 7591,
  "reasoning_tokens": 0,
  "seconds_sum": 3058.1,
  "repeats": [
    1
  ]
}

