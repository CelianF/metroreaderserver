#!/usr/bin/env python3
"""Copie dans donnees/app/ les tables de l'app que le serveur tient à jour.

    python3 outils/donnees_app.py ../metroreader/metroreader/Data [Table …]

Sans nom : les tables déjà servies. Avec : celles-là aussi. Écrase ce qui a été changé ici sans
être reporté dans l'app, et le dit.
"""

import sys
from pathlib import Path

SORTIE = Path(__file__).parent.parent / "donnees/app"


def main(source: str, *noms: str) -> None:
    for nom in sorted({*noms, *(p.stem for p in SORTIE.glob("*.json"))}):
        neuf, cible = (Path(source) / f"{nom}.json").read_bytes(), SORTIE / f"{nom}.json"
        etat = "nouvelle" if not cible.exists() else "identique" if cible.read_bytes() == neuf else "remplacée"
        cible.write_bytes(neuf)
        print(f"{nom} : {etat}")


if __name__ == "__main__":
    main(*sys.argv[1:])
