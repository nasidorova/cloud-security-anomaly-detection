"""Assign a review category to each tuned model alert."""

from pathlib import Path
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"


def get_recommendation(row):
    """Формирование рекомендации по признакам события."""

    event_name = str(row["eventName"])
    event_source = str(row["eventSource"])

    # Операции управления доступом
    if (
        event_source == "iam.amazonaws.com"
        or row["admin_operations_15min"] > 0
    ):
        return (
            "Управление доступом",
            "Проверить изменения ролей, политик "
            "и предоставленных полномочий."
        )

    # Массовые операции с хранилищами
    if (
        event_source == "s3.amazonaws.com"
        and row["s3_operations_15min"] >= 20
    ):
        if "Delete" in event_name:
            return (
                "Операции удаления",
                "Проверить массовое удаление объектов "
                "S3 и наличие резервных копий."
            )

        return (
            "Массовая активность S3",
            "Проверить обоснованность интенсивных "
            "операций с облачным хранилищем."
        )

    # Ошибки выполнения операций
    if row["errors_15min"] >= 5:
        return (
            "Ошибки доступа",
            "Проверить причины ошибок, источники "
            "запросов и полномочия учётной записи."
        )

    # Интенсивная активность
    if row["events_15min"] >= 500:
        return (
            "Высокая интенсивность",
            "Проверить необычно высокую частоту "
            "обращений к облачным ресурсам."
        )

    return (
        "Поведенческая аномалия",
        "Проверить действия учётной записи "
        "и сопоставить их с обычной активностью."
    )


def main():
    """Assign a review category to each tuned model alert."""
    predictions = pd.read_csv(
        RESULTS_DIR / "predictions.csv"
    )

    features = pd.read_csv(
        RESULTS_DIR / "test_features.csv"
    )

    # Файлы должны содержать события в одном порядке.
    if len(predictions) != len(features):
        raise ValueError("Количество событий не совпадает")

    ids_a = predictions["eventID"].fillna("").astype(str)
    ids_b = features["eventID"].fillna("").astype(str)

    if not ids_a.reset_index(drop=True).equals(
        ids_b.reset_index(drop=True)
    ):
        raise ValueError("Порядок событий не совпадает")

    alerts = predictions[
        predictions["prediction_tuned"] == 1
    ].copy()

    feature_columns = [
        "events_15min",
        "s3_operations_15min",
        "errors_15min",
        "admin_operations_15min",
    ]

    for col in feature_columns:
        alerts[col] = features.loc[alerts.index, col]

    recommendations = alerts.apply(
        get_recommendation,
        axis=1,
        result_type="expand"
    )

    alerts["category"] = recommendations[0]
    alerts["recommendation"] = recommendations[1]

    # Сортируем по степени аномальности.
    alerts = alerts.sort_values(
        "anomaly_score",
        ascending=False
    )

    output = RESULTS_DIR / "security_alerts.csv"

    alerts.to_csv(
        output,
        index=False,
        encoding="utf-8-sig"
    )

    summary = (
        alerts["category"]
        .value_counts()
        .rename_axis("category")
        .reset_index(name="count")
    )

    summary.to_csv(
        RESULTS_DIR / "alert_summary.csv",
        index=False,
        encoding="utf-8-sig"
    )

    print("Всего проанализировано:", len(predictions))
    print("Сформировано предупреждений:", len(alerts))

    print("\nРаспределение предупреждений:")
    print(summary.to_string(index=False))

    print("\nПервые 5 предупреждений:")
    print(
        alerts[
            [
                "eventTime",
                "eventName",
                "anomaly_score",
                "category",
                "recommendation"
            ]
        ].head(5).to_string(index=False)
    )

    print("\nРезультаты сохранены!")


if __name__ == "__main__":
    main()
