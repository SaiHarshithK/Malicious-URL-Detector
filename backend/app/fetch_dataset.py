import argparse
import os
import tempfile
import urllib.request
import zipfile
from pathlib import Path

import pandas as pd

from app.features import normalize_url

DATASET_URL = "https://www.kaggle.com/api/v1/datasets/download/sid321axn/malicious-urls-dataset"
DATASET_FILE = "malicious_phish.csv"
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
LABEL_ALIASES = {
    "benign": "benign",
    "legitimate": "benign",
    "safe": "benign",
    "phishing": "phishing",
    "malware": "malicious",
    "defacement": "malicious",
}


def download_dataset(output_path: Path) -> tuple[dict[str, int], int]:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fd, archive_name = tempfile.mkstemp(suffix=".zip", dir=output_path.parent)
    archive_path = Path(archive_name)
    temporary_output = output_path.with_suffix(output_path.suffix + ".tmp")

    try:
        total_bytes = 0
        request = urllib.request.Request(
            DATASET_URL,
            headers={"User-Agent": "Malicious-URL-Detector/1.0"},
        )
        with os.fdopen(fd, "wb") as archive_file, urllib.request.urlopen(request, timeout=60) as response:
            while chunk := response.read(1024 * 1024):
                total_bytes += len(chunk)
                if total_bytes > MAX_ARCHIVE_BYTES:
                    raise ValueError("Dataset archive exceeds the 100 MB download limit")
                archive_file.write(chunk)

        with zipfile.ZipFile(archive_path) as archive:
            matching_files = [
                item for item in archive.infolist()
                if Path(item.filename).name == DATASET_FILE and not item.is_dir()
            ]
            if len(matching_files) != 1:
                raise ValueError(f"Expected exactly one {DATASET_FILE} in the dataset archive")
            with archive.open(matching_files[0]) as csv_file:
                data = pd.read_csv(csv_file, usecols=["url", "type"], dtype=str)

        data = data.rename(columns={"type": "label"}).dropna(subset=["url", "label"])
        data["url"] = data["url"].str.strip()
        data["label"] = data["label"].str.strip().str.lower().map(LABEL_ALIASES)
        data = data[(data["url"] != "") & data["label"].notna()].drop_duplicates("url")
        if data.empty or set(data["label"].unique()) != {"benign", "phishing", "malicious"}:
            raise ValueError("Downloaded dataset does not contain all three expected labels")

        valid_rows = []
        invalid_url_rows = 0
        for url, label in data.itertuples(index=False, name=None):
            try:
                normalized_url = normalize_url(url).geturl()
            except ValueError:
                invalid_url_rows += 1
                continue
            valid_rows.append((normalized_url, label))
        data = pd.DataFrame(valid_rows, columns=("url", "label")).drop_duplicates("url")
        if data.empty or set(data["label"].unique()) != {"benign", "phishing", "malicious"}:
            raise ValueError("Not enough valid URLs remain to train all three classes")

        counts = data["label"].value_counts()
        data.to_csv(temporary_output, index=False)
        os.replace(temporary_output, output_path)
        return (
            {label: int(counts.get(label, 0)) for label in ("benign", "phishing", "malicious")},
            invalid_url_rows,
        )
    finally:
        if archive_path.exists():
            archive_path.unlink()
        if temporary_output.exists():
            temporary_output.unlink()


def main() -> None:
    parser = argparse.ArgumentParser(description="Download and normalize the CC0 Kaggle URL dataset")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/urls.csv"),
        help="CSV output path (default: data/urls.csv)",
    )
    args = parser.parse_args()
    counts, invalid_url_rows = download_dataset(args.output)
    print(f"Prepared {sum(counts.values())} URLs in {args.output}")
    for label, count in counts.items():
        print(f"  {label}: {count}")
    print(f"Skipped malformed or unsupported URLs: {invalid_url_rows}")


if __name__ == "__main__":
    main()
