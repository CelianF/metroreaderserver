#!/usr/bin/env python3
"""Tire donnees/corrections.json des corrections livrées avec l'app.

    python3 outils/corrections.py ../metroreader/metroreader/Data

L'app préfère cette version à la sienne : après avoir retouché ses tables, relancer ceci et déployer.
"""

import json
import sys
from pathlib import Path

TABLES = {"arrets": "StopCorrections", "lignes": "LineCorrections", "portes": "GateCorrections"}
NOTES = {"constate", "raison", "fonde_sur", "remplace"}     # pour qui relit les tables, pas pour l'app


def main(source: str) -> None:
    sortie = Path(__file__).parent.parent / "donnees/corrections.json"
    d = {"version": 1} | {
        cle: [{k: v for k, v in x.items() if k not in NOTES and v is not None}
              for x in json.loads((Path(source) / f"{table}.json").read_text(encoding="utf-8"))]
        for cle, table in TABLES.items()}
    sortie.write_text(json.dumps(d, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(", ".join(f"{len(d[c])} {c}" for c in TABLES), f"{sortie.stat().st_size / 1e3:.0f} ko")


if __name__ == "__main__":
    main(*sys.argv[1:])
