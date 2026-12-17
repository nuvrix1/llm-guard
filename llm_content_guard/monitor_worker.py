"""Private subprocess entry point; scanner inputs are always treated as data."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile

from .models import ScanConfig
from .monitor_report import record_details
from .routing import audit_file


def main() -> None:
    settings = json.load(sys.stdin)
    settings["root"] = Path(settings["root"])
    # The parent removes this private directory even after a killed worker;
    # snapshots and OCR scratch files must not accumulate across watch passes.
    tempfile.tempdir = str(Path(sys.argv[2]).parent)
    result = record_details(audit_file(Path(sys.argv[1]), ScanConfig(**settings)))
    descriptor = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=True)


if __name__ == "__main__":
    main()
