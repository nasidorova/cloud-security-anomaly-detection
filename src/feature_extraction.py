"""Build per-actor trailing windows without looking ahead."""

import json
import zipfile
from pathlib import Path
from collections import defaultdict, deque, Counter

import pandas as pd

# Пути к файлам
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RESULTS_DIR = BASE_DIR / "results"
RESULTS_DIR.mkdir(exist_ok=True)

DATASETS = {
    "train": "base_a.zip",
    "validation": "train_labeled_a.zip",
    "test": "labeled_cloudtrail_a.zip",
}

WINDOW = pd.Timedelta(minutes=15)

ADMIN_OPERATIONS = {
    "CreateUser",
    "DeleteUser",
    "AttachUserPolicy",
    "PutUserPolicy",
    "AttachRolePolicy",
    "PutRolePolicy",
    "CreateAccessKey",
    "UpdateAssumeRolePolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "DeleteTrail",
    "StopLogging",
}


def load_data(filename):
    """Read one split from disk."""
    path = DATA_DIR / filename

    with zipfile.ZipFile(path, "r") as archive:
        json_name = next(
            name for name in archive.namelist()
            if name.endswith(".json")
        )

        with archive.open(json_name) as file:
            records = json.load(file)["Records"]

    return pd.json_normalize(records)


def get_column(df, name, default=""):
    """Return a string column with a fallback for missing values."""
    if name in df.columns:
        return df[name].fillna(default).astype(str)

    return pd.Series(
        default, index=df.index, dtype=str
    )


def identify_actor(row):
    """
    Определяем субъекта события с резервными
    вариантами для разных типов учётных записей.
    """
    for field in [
        "userIdentity.principalId",
        "userIdentity.arn",
        "userIdentity.userName",
        "userIdentity.invokedBy",
    ]:
        value = row.get(field)

        if pd.notna(value) and str(value).strip():
            return str(value)

    identity_type = row.get("userIdentity.type", "Unknown")
    source = row.get("sourceIPAddress", "Unknown")

    # Резервная группа, не подтверждённая
    # как уникальная учётная запись
    return f"unknown:{identity_type}:{source}"


def prepare_events(df):
    """Normalize timestamps and stably sort ties by input order."""
    df = df.copy()

    df["eventTime"] = pd.to_datetime(
        df["eventTime"],
        utc=True,
        errors="coerce"
    )

    df["eventName"] = get_column(df, "eventName")
    df["eventSource"] = get_column(df, "eventSource")
    df["sourceIPAddress"] = get_column(
        df, "sourceIPAddress", "Unknown"
    )

    df["actor_id"] = df.apply(
        identify_actor, axis=1
    )

    error_codes = get_column(df, "errorCode")
    df["is_error"] = (
        error_codes.str.strip().ne("")
    ).astype(int)

    df["is_s3"] = (
        df["eventSource"] == "s3.amazonaws.com"
    ).astype(int)

    df["is_iam"] = (
        df["eventSource"] == "iam.amazonaws.com"
    ).astype(int)

    df["is_admin"] = (
        df["eventName"].isin(ADMIN_OPERATIONS)
    ).astype(int)

    df["is_readonly"] = (
        get_column(df, "readOnly")
        .str.lower()
        .eq("true")
    ).astype(int)

    df["hour"] = df["eventTime"].dt.hour

    # Сортируем по времени, сохраняя исходный
    # индекс для последующего восстановления порядка.
    df["_original_index"] = range(len(df))

    df = df.sort_values(
        ["eventTime", "_original_index"],
        kind="stable"
    ).reset_index(drop=True)

    return df


def extract_features(df):
    """
    Формируем признаки текущего события
    и предыдущей активности того же субъекта
    в 15-минутном окне.
    """

    histories = defaultdict(deque)
    result = []

    for row in df.itertuples(index=False, name="Event"):
        # Используем словарь, чтобы обращаться
        # к столбцам с точками в именах.
        event = row._asdict()

        actor = event["actor_id"]
        current_time = event["eventTime"]

        history = histories[actor]

        # Удаляем события старше 15 минут.
        if pd.notna(current_time):
            while history and (
                current_time - history[0]["time"] > WINDOW
            ):
                history.popleft()

        if pd.isna(current_time):
            history.clear()

        current = {
            "time": current_time,
            "operation": event["eventName"],
            "ip": event["sourceIPAddress"],
            "error": event["is_error"],
            "s3": event["is_s3"],
            "iam": event["is_iam"],
            "admin": event["is_admin"],
        }

        # Текущее событие также входит в окно.
        history.append(current)

        operation_counts = Counter(
            item["operation"] for item in history
        )

        ip_counts = Counter(
            item["ip"] for item in history
        )

        features = {
            "events_15min": len(history),
            "unique_operations_15min": len(
                operation_counts
            ),
            "errors_15min": sum(
                item["error"] for item in history
            ),
            "s3_operations_15min": sum(
                item["s3"] for item in history
            ),
            "iam_operations_15min": sum(
                item["iam"] for item in history
            ),
            "unique_ips_15min": len(ip_counts),
            "admin_operations_15min": sum(
                item["admin"] for item in history
            ),
            "is_readonly": event["is_readonly"],
            "hour": (
                int(event["hour"])
                if pd.notna(event["hour"]) else -1
            ),
            "is_error": event["is_error"],
        }

        result.append(features)

    features_df = pd.DataFrame(result)

    metadata = pd.DataFrame({
        "eventID": get_column(df, "eventID").values,
        "eventTime": df["eventTime"].values,
        "actor_id": df["actor_id"].values,
        "eventName": df["eventName"].values,
        "eventSource": df["eventSource"].values,
        "attack_name": get_column(
            df, "attack_name"
        ).values,
        "should_sample": get_column(
            df, "should_sample", "False"
        ).str.lower().eq("true").astype(int).values,
    })

    combined = pd.concat(
        [metadata, features_df], axis=1
    )

    return combined


def main():
    """Build per-actor trailing windows without looking ahead."""
    for name, archive_name in DATASETS.items():
        print(f"\n{'=' * 55}")
        print(f"Обработка выборки: {name}")
        print("=" * 55)

        raw = load_data(archive_name)
        print("Исходных событий:", len(raw))

        prepared = prepare_events(raw)
        features = extract_features(prepared)

        output_path = (
            RESULTS_DIR / f"{name}_features.csv"
        )

        features.to_csv(
            output_path,
            index=False,
            encoding="utf-8-sig"
        )

        print("Сформировано строк:", len(features))
        print("Количество признаков:", 10)
        print("Уникальных групп субъектов:",
              features["actor_id"].nunique())

        print("\nСтатистика признаков:")
        print(
            features[
                [
                    "events_15min",
                    "unique_operations_15min",
                    "errors_15min",
                    "s3_operations_15min",
                    "iam_operations_15min",
                    "unique_ips_15min",
                    "admin_operations_15min",
                ]
            ].describe().round(2)
        )

        print("\nАномальных событий по разметке:",
              features["should_sample"].sum())

        print("\nСохранено:", output_path)

    print("\nВсе выборки обработаны!")


if __name__ == "__main__":
    main()
