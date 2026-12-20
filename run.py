"""Reproduce the offline experiment from the three local archives."""
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
STAGES = (
    "analyze_dataset", "check_data_integrity", "feature_extraction",
    "train_model", "rule_based_detection", "generate_recommendations",
)


def main():
    """Run each stage in isolation and stop on the first failure."""
    required = ("base_a.zip", "train_labeled_a.zip", "labeled_cloudtrail_a.zip")
    missing = [name for name in required if not (ROOT / "data" / name).is_file()]
    if missing:
        raise SystemExit("Missing: " + ", ".join(missing) + ". See data/README.md")
    for stage in STAGES:
        print(f"\n--- {stage} ---", flush=True)
        subprocess.run(
            [sys.executable, "-X", "utf8", str(ROOT / "src" / f"{stage}.py")],
            check=True, env={**os.environ, "MPLBACKEND": "Agg"},
        )


if __name__ == "__main__":
    main()
