from __future__ import annotations

import json
from pathlib import Path
from typing import List, Dict

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _load_json(name: str) -> List[Dict]:
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))


def load_ccm_controls() -> List[Dict]:
    return _load_json("ccm_v4_1_controls.json")


def load_cloud_controls() -> List[Dict]:
    return _load_json("cloud_controls.json")


def all_controls() -> List[Dict]:
    return load_ccm_controls() + load_cloud_controls()
