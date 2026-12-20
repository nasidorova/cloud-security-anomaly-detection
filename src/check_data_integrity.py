"""Report repeated IDs, cross-split overlap and field coverage."""

import json
import zipfile
from pathlib import Path

import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

FILES = {
    "train": "base_a.zip",
    "validation": "train_labeled_a.zip",
    "test": "labeled_cloudtrail_a.zip",
}


def load_data(filename):
    """Read one split from disk."""
    with zipfile.ZipFile(DATA_DIR / filename) as archive:
        json_name = next(
            name for name in archive.namelist()
            if name.endswith(".json")
        )

        with archive.open(json_name) as file:
            records = json.load(file)["Records"]

    return pd.json_normalize(records)



def main():
    """Report repeated IDs, cross-split overlap and field coverage."""
    datasets = {
        name: load_data(filename)
        for name, filename in FILES.items()
    }


    print("=" * 60)
    print("ПРОВЕРКА ПЕРЕСЕЧЕНИЯ СОБЫТИЙ")
    print("=" * 60)

    event_sets = {}

    for name, df in datasets.items():
        event_ids = set(
            df.get(
                "eventID",
                pd.Series(dtype=str)
            ).dropna().astype(str)
        )

        event_sets[name] = event_ids

        print(f"\n{name}:")
        print("Всего событий:", len(df))
        print("Уникальных eventID:", len(event_ids))
        print(
            "Повторяющихся eventID внутри выборки:",
            len(df) - len(event_ids)
        )


    pairs = [
        ("train", "validation"),
        ("train", "test"),
        ("validation", "test")
    ]

    print("\nПересечения между выборками:")

    for first, second in pairs:
        intersection = (
            event_sets[first] & event_sets[second]
        )

        print(
            f"{first} / {second}:",
            len(intersection)
        )


    print("\n" + "=" * 60)
    print("ДОСТУПНОСТЬ ПОЛЕЙ")
    print("=" * 60)

    required_fields = [
        "eventTime",
        "eventName",
        "eventSource",
        "sourceIPAddress",
        "userIdentity.type",
        "userIdentity.principalId",
        "userIdentity.arn",
        "userIdentity.userName",
        "errorCode",
        "readOnly",
        "eventID",
        "should_sample"
    ]

    for name, df in datasets.items():
        print(f"\n{name}:")

        for field in required_fields:
            if field in df.columns:
                percent = df[field].notna().mean() * 100
                print(f"{field}: {percent:.1f}%")
            else:
                print(f"{field}: отсутствует")


    print("\n" + "=" * 60)
    print("УНИКАЛЬНЫЕ УЧЁТНЫЕ ЗАПИСИ")
    print("=" * 60)

    for name, df in datasets.items():
        print(f"\n{name}:")

        for field in [
            "userIdentity.principalId",
            "userIdentity.arn",
            "userIdentity.userName"
        ]:
            if field in df.columns:
                print(
                    field,
                    df[field].nunique()
                )

    print("\nПроверка завершена!")


if __name__ == "__main__":
    main()
