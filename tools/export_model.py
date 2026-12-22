"""
Export the trained PhishGuard model for the browser extension.

    py -V:3.13 tools/export_model.py            # models/phishguard.json.gz -> extension/model/model.json

The extension only needs, for every word, how much it pushes an email towards
phishing (log P(word|phish) - log P(word|safe)), plus one bias value. That keeps
the file small and gives exactly the same probabilities as the Python model.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishguard.model import NaiveBayes  # noqa: E402

DECIMALS = 6


def export(model: NaiveBayes, metrics: dict | None = None) -> dict:
    weights = {w: round(ll[1] - ll[0], DECIMALS) for w, ll in model.log_likelihood.items()}
    weights = {w: v for w, v in weights.items() if v != 0.0}     # neutral words change nothing
    out = {
        "format": "phishguard-nb-1",
        "version": dt.date.today().isoformat(),
        "bias": round(model.log_prior[1] - model.log_prior[0], DECIMALS),
        "temperature": round(model.temperature, 4),
        "weights": weights,
    }
    if metrics:
        out["metrics"] = {k: metrics[k] for k in ("accuracy", "precision", "recall", "f1", "roc_auc") if k in metrics}
        if "emails_total" in metrics:
            out["trained_on"] = metrics["emails_total"]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--model", default=ROOT / "models" / "phishguard.json.gz", type=Path)
    ap.add_argument("--metrics", default=ROOT / "reports" / "metrics.json", type=Path)
    ap.add_argument("--out", default=ROOT / "extension" / "model" / "model.json", type=Path)
    args = ap.parse_args(argv)
    if not args.model.exists():
        print(f"Model not found: {args.model}\nCopy phishguard.json.gz into the models folder first.")
        return 1
    metrics = json.loads(args.metrics.read_text()) if args.metrics.exists() else None
    data = export(NaiveBayes.load(args.model), metrics)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    print(f"Exported {len(data['weights']):,} words to {args.out} ({args.out.stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
