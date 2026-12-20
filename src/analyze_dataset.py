"""Profile record fields and event frequencies for each archive."""

import json
import zipfile
from pathlib import Path

import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RESULTS_DIR = BASE_DIR / "results"

RESULTS_DIR.mkdir(exist_ok=True)

DATASETS = {
    "train_normal": "base_a.zip",
    "validation": "train_labeled_a.zip",
    "test": "labeled_cloudtrail_a.zip",
}


def load_cloudtrail(archive_name):
    """Flatten the JSON Records array inside a ZIP archive."""
    path = DATA_DIR / archive_name

    with zipfile.ZipFile(path, "r") as archive:
        json_files = [
            name for name in archive.namelist()
            if name.endswith(".json")
        ]

        if not json_files:
            raise ValueError(
                f"JSON не найден в {archive_name}"
            )

        with archive.open(json_files[0]) as file:
            data = json.load(file)

    records = data["Records"]
    return pd.json_normalize(records)


def analyze_dataset(name, df):
    """Summarize operations, services and labels."""
    print("\n" + "=" * 60)
    print(f"DATASET: {name}")
    print("=" * 60)

    print("Количество событий:", len(df))
    print("Количество столбцов:", len(df.columns))

    print("\nПервые 20 столбцов:")
    print(df.columns.tolist()[:20])

    print("\nТипы пользователей:")
    if "userIdentity.type" in df.columns:
        print(df["userIdentity.type"].value_counts())

    print("\nСамые частые операции:")
    if "eventName" in df.columns:
        print(df["eventName"].value_counts().head(10))

    print("\nСамые частые сервисы:")
    if "eventSource" in df.columns:
        print(df["eventSource"].value_counts().head(10))

    print("\nПроверка меток атак:")

    for column in ["should_sample", "attack_name"]:
        if column in df.columns:
            print(f"\n{column}:")
            print(
                df[column]
                .astype(str)
                .value_counts(dropna=False)
                .head(20)
            )
        else:
            print(f"{column}: отсутствует")

    print("\nВременной диапазон:")
    if "eventTime" in df.columns:
        times = pd.to_datetime(
            df["eventTime"],
            errors="coerce",
            utc=True
        )
        print("Начало:", times.min())
        print("Конец:", times.max())



def main():
    """Profile record fields and event frequencies for each archive."""
    for name, archive_name in DATASETS.items():
        df = load_cloudtrail(archive_name)

        analyze_dataset(name, df)

        # Сохраняем информацию о структуре данных
        columns_df = pd.DataFrame({
            "column": df.columns,
            "non_null_count": df.notna().sum().values,
        })

        columns_df.to_csv(
            RESULTS_DIR / f"{name}_columns.csv",
            index=False,
            encoding="utf-8-sig"
        )

    print("\nАнализ завершён!")


if __name__ == "__main__":
    main()
