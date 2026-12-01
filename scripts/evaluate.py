import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.agents.phishing import (
    calculate_email_risk_score,
    get_email_risk_level,
)
from backend.app.tools.email_parser import parse_email


LABELS_FILE = ROOT / "test-data" / "labels.csv"
SAMPLES_FILE = ROOT / "test-data" / "emails" / "meajor_email_samples.csv"


def load_labels():
    with LABELS_FILE.open("r", encoding="utf-8-sig", newline="") as file:
        rows = csv.DictReader(file)
        return {
            row["sample_id"]: row["label"].strip().lower()
            for row in rows
            if row.get("sample_type", "").strip().lower() == "email"
        }


def load_samples():
    with SAMPLES_FILE.open("r", encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def main():
    labels = load_labels()
    samples = load_samples()

    results = []

    for sample in samples:
        sample_id = sample["sample_id"].strip()

        if sample_id not in labels:
            continue

        actual = labels[sample_id]

        if actual not in {"benign", "phishing"}:
            continue

        subject = sample.get("subject", "")
        body = sample.get("body", "")
        urls = sample.get("urls", "")

        raw_email = (
            f"Subject: {subject}\n"
            f"\n{body}\n"
            f"\n{urls}"
        )

        parsed = parse_email(raw_email)
        score = calculate_email_risk_score(parsed["detections"])
        risk_level = get_email_risk_level(score)
        predicted = "phishing" if risk_level in {"MEDIUM", "HIGH"} else "benign"

        results.append({
            "sample_id": sample_id,
            "actual": actual,
            "predicted": predicted,
            "score": score,
            "risk": risk_level,
        })

    if not results:
        raise SystemExit("No matching labelled email samples were found.")

    tp = sum(r["actual"] == "phishing" and r["predicted"] == "phishing" for r in results)
    tn = sum(r["actual"] == "benign" and r["predicted"] == "benign" for r in results)
    fp = sum(r["actual"] == "benign" and r["predicted"] == "phishing" for r in results)
    fn = sum(r["actual"] == "phishing" and r["predicted"] == "benign" for r in results)

    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else 0.0

    print("\nCYBERGUARD AI - EMAIL EVALUATION")
    print("=" * 72)
    print(f"{'Sample ID':<24} {'Actual':<12} {'Predicted':<12} {'Score':>7} {'Risk':>8}")
    print("-" * 72)

    for result in results:
        print(
            f"{result['sample_id']:<24} "
            f"{result['actual']:<12} "
            f"{result['predicted']:<12} "
            f"{result['score']:>7} "
            f"{result['risk']:>8}"
        )

    print("\nMETRICS")
    print("-" * 32)
    print(f"Evaluated email samples: {len(results)}")
    print(f"True positives:          {tp}")
    print(f"True negatives:          {tn}")
    print(f"False positives:         {fp}")
    print(f"False negatives:         {fn}")
    precision_display = (
        f"{precision:.2%}" if precision is not None else "N/A"
    )
    print(f"Precision:               {precision_display}")
    print(f"Recall:                  {recall:.2%}")

    if tp + fp == 0:
        print("Precision note:          Undefined in this run (no phishing predictions).")

    print("\nSCOPE NOTE")
    print("Only labelled email samples were evaluated.")
    print("URL-feature records were excluded because they are not raw URLs.")
    print("Results describe this small sample only, not overall detector performance.")


if __name__ == "__main__":
    main()
