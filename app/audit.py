"""
Journal d'audit applicatif : trace qui a fait quoi, quand, sur quel
utilisateur cible, avec succès ou échec. Format JSON Lines (un événement
par ligne), facile à ingérer par un outil de log centralisé plus tard.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

from app.config import AUDIT_LOG_PATH


def log_action(actor: str, action: str, target: str = "", outcome: str = "success", details: str = "") -> None:
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "action": action,
        "target": target,
        "outcome": outcome,
        "details": details,
    }
    path = Path(AUDIT_LOG_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
