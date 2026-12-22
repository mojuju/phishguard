"""
Calibrate an already-trained model without retraining it.

    py tools/calibrate.py            # needs data/emails.csv and models/phishguard.json.gz

Naive Bayes is over-confident: it often says 0% or 100%. This fits a
temperature T on the same held-out test emails train.py uses (same split,
same seed), saves it in the model, and records it in reports/metrics.json.
Accuracy, precision, recall and ROC-AUC don't change: only the confidence.
Then run tools/export_model.py again to update the browser extension.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishguard import data  # noqa: E402
from phishguard.model import NaiveBayes  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Calibrate the PhishGuard model's confidence.")
    ap.add_argument("--data", default=ROOT / "data" / "emails.csv", type=Path)
    ap.add_argument("--model", default=ROOT / "models" / "phishguard.json.gz", type=Path)
    ap.add_argument("--metrics", default=ROOT / "reports" / "metrics.json", type=Path)
    ap.add_argument("--test-size", type=float, default=0.2)
    args = ap.parse_args(argv)
    for f in (args.data, args.model):
        if not Path(f).exists():
            print(f"Not found: {f}")
            return 1
    texts, labels = data.load_dataset(args.data)
    _, X_test, _, y_test = data.train_test_split(texts, labels, args.test_size)
    model = NaiveBayes.load(args.model)
    before = sum(1 for t in X_test if model.predict_proba(t) in (0.0, 1.0) or abs(model.predict_proba(t) - 0.5) > 0.499)
    temp = model.fit_temperature(X_test, y_test)
    after = sum(1 for t in X_test if abs(model.predict_proba(t) - 0.5) > 0.499)
    model.save(args.model)
    if args.metrics.exists():
        m = json.loads(args.metrics.read_text(encoding="utf-8"))
        m["temperature"] = round(temp, 3)
        args.metrics.write_text(json.dumps(m, indent=2), encoding="utf-8")
    print(f"Temperature T = {temp:.1f}")
    print(f"Emails scored as almost exactly 0% or 100%: {before:,} before, {after:,} after (of {len(X_test):,})")
    print("Saved. Now run:  py tools/export_model.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
