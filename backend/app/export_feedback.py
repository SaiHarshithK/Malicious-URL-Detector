import argparse
import csv
from pathlib import Path

from sqlalchemy import select

from app.db import SessionLocal
from app.models import Feedback, Scan


def export_feedback(output: Path) -> int:
    with SessionLocal() as db:
        rows = db.execute(
            select(Scan.url_origin, Feedback.corrected_label)
            .join(Feedback, Feedback.scan_id == Scan.id)
            .order_by(Feedback.created_at.asc())
        ).all()

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(("url", "label"))
        writer.writerows(rows)
    return len(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export submitted scan corrections for review")
    parser.add_argument("--output", type=Path, required=True, help="CSV output path")
    args = parser.parse_args()
    count = export_feedback(args.output)
    print(f"Exported {count} feedback rows to {args.output}")


if __name__ == "__main__":
    main()
