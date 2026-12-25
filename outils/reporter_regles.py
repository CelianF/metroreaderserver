#!/usr/bin/env python3
"""Reporte dans l'app les règles en ligne, exportées depuis le panneau (Mon accès > Exporter).

    python3 outils/reporter_regles.py regles.json ../metroreader/metroreader/Data

Elles servent alors aussi hors ligne au premier lancement, et à ceux qui refusent les patchs.
Lancer ensuite outils/donnees_app.py : le panneau verra qu'elles sont livrées.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from navireader import catalogue, regles  # noqa: E402


def ecrire(modele: str, table) -> str:
    """Dans la mise en forme du fichier d'origine, pour que le diff ne montre que les règles."""
    fin = "\n" if modele.endswith("\n") else ""
    options = {"indent": 2} if modele.count("\n") > 1 else {"separators": (",", ":")}
    return json.dumps(table, ensure_ascii=False, **options) + fin


def main(export: str, data: str) -> None:
    liste = [tuple(x) for x in json.loads(Path(export).read_text(encoding="utf-8"))["regles"]]
    cat = catalogue.ouvrir()
    for genre, nom in regles.TABLES.items():
        f = Path(data) / f"{nom}.json"
        texte = f.read_text(encoding="utf-8")
        table = json.loads(texte)
        change = regles.appliquer(genre, table, liste, cat)
        if change:
            f.write_text(ecrire(texte, table), encoding="utf-8")
        print(f"{nom} : {'mise à jour' if change else 'rien à changer'}")


if __name__ == "__main__":
    main(*sys.argv[1:])
