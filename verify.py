"""Compare a fresh run against the published aggregate tables."""
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent


def main():
    """Allow floating-point roundoff, but report changed counts."""
    for name in ("model_metrics", "rules_metrics", "comparison",
                 "attack_detection", "alert_summary"):
        expected = pd.read_csv(ROOT / "reference" / f"{name}.csv")
        observed = pd.read_csv(ROOT / "results" / f"{name}.csv")
        pd.testing.assert_frame_equal(
            expected, observed, check_exact=False, atol=1e-10, rtol=0
        )
        print(f"OK: {name}")


if __name__ == "__main__":
    main()
