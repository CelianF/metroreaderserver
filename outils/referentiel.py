#!/usr/bin/env python3
"""Tire donnees/referentiel.json des tables de l'app.

    python3 outils/referentiel.py ../metroreader/metroreader/Data
"""

import json
import sys
from pathlib import Path


def main(source: str) -> None:
    data = Path(source)
    lire = lambda n: json.loads((data / f"{n}.json").read_text(encoding="utf-8"))
    infos = {}
    for l in lire("NavigoLines"):
        infos.setdefault(l["public_id"], (l["name"], l["mode"]))

    lignes = {}
    for ident, arrets in sorted(lire("LineStops").items()):
        nom, mode = infos.get(ident, (None, None))
        lignes[ident] = {"nom": nom, "mode": mode, "arrets": [
            [a.get("alias") or a["name"], a["lat"], a["lon"],
             sorted({a["name"], *a.get("autres", [])} - {a.get("alias") or a["name"]})]
            for a in arrets]}

    fer = {}
    for s in lire("NavigoStations")["stations"]:
        if s["mode"] in ("Train", "Métro") and (s["lat"] or s["lon"]):
            fer.setdefault(s["name"], [s["lat"], s["lon"]])

    sortie = Path(__file__).parent.parent / "donnees/referentiel.json"
    sortie.write_text(json.dumps({"lignes": lignes, "fer": dict(sorted(fer.items()))},
                                 ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"{len(lignes)} lignes, {len(fer)} gares et stations, {sortie.stat().st_size / 1e6:.1f} Mo")


if __name__ == "__main__":
    main(*sys.argv[1:])
