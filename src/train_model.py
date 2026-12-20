"""Fit Isolation Forest on benign events and calibrate on validation only."""

from pathlib import Path
import json
import time

import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    ConfusionMatrixDisplay,
)

BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"
RESULTS_DIR.mkdir(exist_ok=True)

FEATURES = [
    "events_15min",
    "unique_operations_15min",
    "errors_15min",
    "s3_operations_15min",
    "iam_operations_15min",
    "unique_ips_15min",
    "is_readonly",
    "hour",
    "is_error",
]


def load_dataset(name):
    """Read features and reject missing model inputs."""
    path = RESULTS_DIR / f"{name}_features.csv"
    df = pd.read_csv(path)

    if df[FEATURES].isna().any().any():
        raise ValueError(f"Есть пропуски в {name}")

    return df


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


def select_threshold(scores, labels):
    """Choose the lowest candidate attaining the highest validation F1."""
    # Порог подбираем только на валидации.
    thresholds = np.unique(
        np.quantile(scores, np.linspace(0, 1, 501))
    )

    best_threshold = None
    best_f1 = -1

    for threshold in thresholds:
        predictions = (scores > threshold).astype(int)

        value = f1_score(
            labels, predictions, zero_division=0
        )

        if value > best_f1:
            best_f1 = value
            best_threshold = float(threshold)

    return best_threshold, best_f1


def print_metrics(name, metrics):
    """Print counts and ratios for one evaluation."""
    print(f"\n{name}")

    for key, value in metrics.items():
        if isinstance(value, float):
            print(f"{key}: {value:.4f}")
        else:
            print(f"{key}: {value}")


def main():
    """Fit Isolation Forest on benign events and calibrate on validation only."""
    train = load_dataset("train")
    validation = load_dataset("validation")
    test = load_dataset("test")

    X_train = train[FEATURES]
    X_val = validation[FEATURES]
    X_test = test[FEATURES]

    y_val = validation["should_sample"].astype(int)
    y_test = test["should_sample"].astype(int)

    print("Обучение Isolation Forest...")

    model = IsolationForest(
        n_estimators=200,
        max_samples="auto",
        contamination="auto",
        random_state=42,
        n_jobs=-1,
    )

    start = time.perf_counter()
    model.fit(X_train)
    training_time = time.perf_counter() - start

    print(f"Время обучения: {training_time:.3f} с")

    # Чем выше значение, тем аномальнее событие.
    val_scores = -model.decision_function(X_val)

    default_val_pred = (val_scores > 0).astype(int)

    print_metrics(
        "Валидация: стандартный порог",
        calculate_metrics(y_val, default_val_pred)
    )

    threshold, best_f1 = select_threshold(
        val_scores, y_val
    )

    print(f"\nПодобранный порог: {threshold:.6f}")
    print(f"F1 на валидации: {best_f1:.4f}")

    adjusted_val_pred = (
        val_scores > threshold
    ).astype(int)

    print_metrics(
        "Валидация: настроенный порог",
        calculate_metrics(y_val, adjusted_val_pred)
    )

    # Итоговая проверка — без настройки на тесте.
    start = time.perf_counter()
    test_scores = -model.decision_function(X_test)
    inference_time = time.perf_counter() - start

    default_test_pred = (
        test_scores > 0
    ).astype(int)

    adjusted_test_pred = (
        test_scores > threshold
    ).astype(int)

    default_metrics = calculate_metrics(
        y_test, default_test_pred
    )

    adjusted_metrics = calculate_metrics(
        y_test, adjusted_test_pred
    )

    print_metrics(
        "Тест: стандартный порог",
        default_metrics
    )

    print_metrics(
        "Тест: настроенный порог",
        adjusted_metrics
    )

    print(
        f"\nВремя анализа теста: {inference_time:.3f} с"
    )

    # Сохраняем таблицу метрик.
    metrics_df = pd.DataFrame([
        {"method": "default", **default_metrics},
        {"method": "tuned", **adjusted_metrics},
    ])

    metrics_df.to_csv(
        RESULTS_DIR / "model_metrics.csv",
        index=False,
        encoding="utf-8-sig",
    )

    # Сохраняем все предсказания.
    predictions = test[[
        "eventID",
        "eventTime",
        "actor_id",
        "eventName",
        "eventSource",
        "attack_name",
        "should_sample",
    ]].copy()

    predictions["anomaly_score"] = test_scores
    predictions["prediction_default"] = default_test_pred
    predictions["prediction_tuned"] = adjusted_test_pred

    predictions.to_csv(
        RESULTS_DIR / "predictions.csv",
        index=False,
        encoding="utf-8-sig",
    )

    # Матрица ошибок.
    matrix = confusion_matrix(
        y_test, adjusted_test_pred, labels=[0, 1]
    )

    disp = ConfusionMatrixDisplay(
        confusion_matrix=matrix,
        display_labels=["Normal", "Attack"],
    )

    disp.plot(cmap="Blues", values_format="d")
    plt.title("Isolation Forest: Confusion Matrix")
    plt.tight_layout()
    plt.savefig(
        RESULTS_DIR / "confusion_matrix.png",
        dpi=200,
    )
    plt.close()

    # Распределение оценок аномальности.
    plt.figure(figsize=(9, 5))

    plt.hist(
        test_scores[y_test.to_numpy() == 0],
        bins=50,
        alpha=0.6,
        label="Normal",
    )

    plt.hist(
        test_scores[y_test.to_numpy() == 1],
        bins=50,
        alpha=0.6,
        label="Attack",
    )

    plt.axvline(
        threshold,
        linestyle="--",
        label="Selected threshold",
    )

    plt.xlabel("Anomaly score")
    plt.ylabel("Number of events")
    plt.title("Distribution of anomaly scores")
    plt.legend()
    plt.tight_layout()
    plt.savefig(
        RESULTS_DIR / "anomaly_scores.png",
        dpi=200,
    )
    plt.close()

    # Обнаружение отдельных сценариев атак.
    attack_results = predictions[
        predictions["should_sample"] == 1
    ].copy()

    attack_summary = attack_results.groupby(
        "attack_name", dropna=False
    ).agg(
        events=("should_sample", "size"),
        detected=("prediction_tuned", "sum"),
    ).reset_index()

    attack_summary["recall"] = (
        attack_summary["detected"]
        / attack_summary["events"]
    )

    attack_summary.to_csv(
        RESULTS_DIR / "attack_detection.csv",
        index=False,
        encoding="utf-8-sig",
    )

    joblib.dump(
        model,
        RESULTS_DIR / "isolation_forest.joblib",
    )

    with open(
        RESULTS_DIR / "experiment_config.json",
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            {
                "features": FEATURES,
                "n_estimators": 200,
                "random_state": 42,
                "threshold": threshold,
                "training_time_seconds": training_time,
                "inference_time_seconds": inference_time,
            },
            file,
            ensure_ascii=False,
            indent=2,
        )

    print("\nРезультаты обнаружения атак:")
    print(attack_summary.to_string(index=False))

    print("\nЭксперимент завершён!")
    print("Результаты сохранены в папку results.")


if __name__ == "__main__":
    main()
