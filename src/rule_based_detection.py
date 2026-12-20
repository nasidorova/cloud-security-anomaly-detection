"""Benchmark an OR of thresholds chosen on the validation split."""

from pathlib import Path
from itertools import product

import numpy as np
import pandas as pd
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"

RULE_FEATURES = [
    "events_15min",
    "s3_operations_15min",
    "errors_15min",
]

QUANTILES = [
    0.90, 0.95, 0.98,
    0.99, 0.995, 0.999, 1.0
]


def load_data(name):
    """Read one split from disk."""
    return pd.read_csv(
        RESULTS_DIR / f"{name}_features.csv"
    )


def predict_rules(df, thresholds):
    """Flag rows exceeding any finite threshold; infinity disables a rule."""
    predictions = np.zeros(len(df), dtype=bool)

    for feature, threshold in thresholds.items():
        if np.isfinite(threshold):
            predictions |= (
                df[feature].to_numpy() > threshold
            )

    return predictions.astype(int)


def calculate_metrics(y_true, y_pred):
    """Evaluate event-level predictions against the binary labels."""
    tn, fp, fn, tp = confusion_matrix(
        y_true, y_pred, labels=[0, 1]
    ).ravel()

    return {
        "TP": int(tp),
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "Precision": precision_score(
            y_true, y_pred, zero_division=0
        ),
        "Recall": recall_score(
            y_true, y_pred, zero_division=0
        ),
        "F1": f1_score(
            y_true, y_pred, zero_division=0
        ),
        "FPR": fp / (fp + tn) if fp + tn else 0,
    }


def main():
    """Benchmark an OR of thresholds chosen on the validation split."""
    train = load_data("train")
    validation = load_data("validation")
    test = load_data("test")

    y_val = validation["should_sample"].astype(int)
    y_test = test["should_sample"].astype(int)

    print("Подготовка правил обнаружения...")

    candidates = {}

    for feature in RULE_FEATURES:
        values = train[feature].to_numpy()

        thresholds = np.quantile(
            values, QUANTILES
        ).tolist()

        # Бесконечность означает отключение правила.
        candidates[feature] = sorted(
            set(float(x) for x in thresholds)
        ) + [float("inf")]

    best_f1 = -1
    best_thresholds = None

    print("Настройка правил на валидации...")

    for combination in product(
        *(candidates[f] for f in RULE_FEATURES)
    ):
        thresholds = dict(
            zip(RULE_FEATURES, combination)
        )

        if all(
            np.isinf(value)
            for value in thresholds.values()
        ):
            continue

        predictions = predict_rules(
            validation, thresholds
        )

        score = f1_score(
            y_val, predictions, zero_division=0
        )

        if score > best_f1:
            best_f1 = score
            best_thresholds = thresholds.copy()

    print("\nВыбранные правила:")

    for feature, threshold in best_thresholds.items():
        if np.isinf(threshold):
            print(f"{feature}: отключено")
        else:
            print(f"{feature} > {threshold:.2f}")

    print(f"\nF1 на валидации: {best_f1:.4f}")

    # Итоговая проверка без изменения правил.
    predictions = predict_rules(
        test, best_thresholds
    )

    metrics = calculate_metrics(
        y_test, predictions
    )

    print("\nРЕЗУЛЬТАТЫ НА ТЕСТЕ")

    for key, value in metrics.items():
        if isinstance(value, float):
            print(f"{key}: {value:.4f}")
        else:
            print(f"{key}: {value}")

    # Сохраняем результаты правил.
    pd.DataFrame([
        {"method": "Rules", **metrics}
    ]).to_csv(
        RESULTS_DIR / "rules_metrics.csv",
        index=False,
        encoding="utf-8-sig"
    )

    # Сравнение с Isolation Forest.
    model_metrics = pd.read_csv(
        RESULTS_DIR / "model_metrics.csv"
    )

    model_row = model_metrics.loc[
        model_metrics["method"] == "tuned"
    ].iloc[0]

    comparison = pd.DataFrame([
        {
            "method": "Isolation Forest",
            "Precision": model_row["Precision"],
            "Recall": model_row["Recall"],
            "F1": model_row["F1"],
            "FPR": model_row["FPR"],
        },
        {
            "method": "Rules",
            "Precision": metrics["Precision"],
            "Recall": metrics["Recall"],
            "F1": metrics["F1"],
            "FPR": metrics["FPR"],
        },
    ])

    comparison.to_csv(
        RESULTS_DIR / "comparison.csv",
        index=False,
        encoding="utf-8-sig"
    )

    print("\nСРАВНЕНИЕ МЕТОДОВ")
    print(comparison.round(4).to_string(index=False))

    print("\nРезультаты сохранены!")


if __name__ == "__main__":
    main()
