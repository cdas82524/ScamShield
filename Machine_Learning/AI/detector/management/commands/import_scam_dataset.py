import csv
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from detector.models import ScamDatasetRecord


class Command(BaseCommand):
    help = "Import or update curated examples from detector/data/messages.csv."

    def handle(self, *args, **options):
        path = Path(__file__).resolve().parents[2] / "data" / "messages.csv"
        required = {"message_id", "message_text", "language", "scam_category", "label"}
        with path.open(encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            if not required.issubset(reader.fieldnames or []):
                raise CommandError(f"Dataset must include these columns: {', '.join(sorted(required))}")
            updated = 0
            for row in reader:
                try:
                    label = int(row["label"])
                    message_id = int(row["message_id"])
                    if label not in (0, 1, 2):
                        raise ValueError("label must be 0, 1 or 2")
                except (TypeError, ValueError) as error:
                    raise CommandError(f"Invalid dataset row {row.get('message_id', '?')}: {error}") from error
                ScamDatasetRecord.objects.update_or_create(
                    message_id=message_id,
                    defaults={
                        "message_text": row["message_text"].strip(),
                        "language": row["language"].strip(),
                        "scam_category": row["scam_category"].strip(),
                        "label": label,
                    },
                )
                updated += 1
        self.stdout.write(self.style.SUCCESS(f"Imported or updated {updated} dataset records from {path}."))