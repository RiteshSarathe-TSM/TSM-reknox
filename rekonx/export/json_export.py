"""JSON export for recon results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def export_json(data: dict[str, Any], output_path: str) -> str:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str, ensure_ascii=False)
    return str(path.resolve())
