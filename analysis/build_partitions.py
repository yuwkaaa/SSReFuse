#!/usr/bin/env python3
"""Write analysis/data/partitions.csv for D1 (E1/E2/E4 views)."""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))

from analysis.common import (  # noqa: E402
    DATA_DIR, build_predictions, inventory_proposed, load_corpus,
    load_probe_dynamic, write_csv,
)


def main() -> int:
    corpus = load_corpus()
    dyn = load_probe_dynamic(corpus)
    predictions = build_predictions(corpus, dyn)
    proposed = inventory_proposed(corpus)
    rows = []
    for variant in corpus.variants:
        rows.append({
            "dataset": "D1",
            "variant_id": variant.id,
            "app": variant.app,
            "language": variant.lang,
            "label": variant.label,
            "end_to_end": "1",
            "paired_inventory": "1" if variant.id in proposed else "0",
            "guard_aware_definite": "1" if predictions[
                "llm_guard_aware_high"][variant.id]["definite"] else "0",
        })
    write_csv(DATA_DIR / "partitions.csv",
              ["dataset", "variant_id", "app", "language", "label",
               "end_to_end", "paired_inventory", "guard_aware_definite"], rows)
    print(f"wrote {DATA_DIR / 'partitions.csv'} rows={len(rows)} "
          f"paired_inventory={len(proposed)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
