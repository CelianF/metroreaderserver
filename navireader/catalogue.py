"""Ce que les tables de l'app savent des lignes et des arrêts, rangé pour le panneau.

NavigoStations pèse 9 Mo et en prend cent une fois lue, sur les 160 du conteneur. Elle est donc
rangée d'avance dans un fichier SQLite, à la construction de l'image :

    python -m navireader.catalogue
"""

import json
import math
import sqlite3
import sys
import tempfile
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from .noms import comparable

DONNEES = Path(__file__).parent.parent / "donnees"
FICHIER = DONNEES / "catalogue.db"
# Au-delà, ce n'est pas un code de carte : certains réseaux ont déclaré l'identifiant du poteau.
CODE_MAX = 65535
PRES = 250      # mètres : deux noms différents, le même arrêt
VU, TABLE, DEDUIT = "vu", "table", "deduit"

SCHEMA = """
CREATE TABLE lignes (id TEXT PRIMARY KEY, nom TEXT, mode TEXT, fond TEXT, encre TEXT, connue INTEGER) WITHOUT ROWID;
CREATE TABLE courses (exploitant INTEGER, course INTEGER, mode TEXT, ligne TEXT);
CREATE TABLE arrets (ligne TEXT, rang INTEGER, nom TEXT, lat REAL, lon REAL, noms TEXT, PRIMARY KEY (ligne, rang)) WITHOUT ROWID;
CREATE TABLE codes (id INTEGER PRIMARY KEY, exploitant INTEGER, mode TEXT, code INTEGER, course INTEGER, nom TEXT, lat REAL, lon REAL);
CREATE TABLE code_lignes (id INTEGER, ligne TEXT, PRIMARY KEY (id, ligne)) WITHOUT ROWID;
CREATE TABLE couverture (ligne TEXT, rang INTEGER, exploitant INTEGER, mode TEXT, code INTEGER, foi TEXT,
    PRIMARY KEY (ligne, rang, exploitant, mode, code)) WITHOUT ROWID;
"""
INDEX = """
CREATE INDEX i_courses ON courses (exploitant, course, mode);
CREATE INDEX i_courses_ligne ON courses (ligne);
CREATE INDEX i_codes ON codes (exploitant, mode, code);
"""

# Où l'app cherche les arrêts d'un exploitant (NavigoStations.listes) : la table le range parfois
# sous un autre numéro que celui de la carte.
LISTES = {2: (1,), 3: (59, 3), 6: (6, 222), 19: (19, 1)}


# Ce que l'app sait lire sans que la table le dise. Orlyval ne se valide qu'à Antony : ses deux gares
# d'Orly n'ont pas de portiques. Les deux gares du funiculaire écrivent le même code (deux passages
# sur une carte le 8 novembre 2026, par deux lignes de portiques), donc il les couvre toutes les deux.
SANS_PORTIQUE = {"C01388": {"Orly 1-2-3", "Orly 4"}}
COURSES_DE_L_APP = [(14, 29, "Métro", "C01388")]
CODES_DE_L_APP = {(14, "Métro", 9393): [("C01388", "Antony")], (59, "Métro", 14929): [("C01388", "Antony")],
                  (59, "Métro", 15904): [("C01385", "Funiculaire Gare basse"), ("C01385", "Funiculaire Gare haute")]}


def listes(exploitant: int) -> tuple[int, ...]:
    return LISTES.get(exploitant, (exploitant,))


def annonceurs(table: int) -> set[int]:
    return {table} | {e for e, l in LISTES.items() if table in l}


comparable_vite = lru_cache(maxsize=60_000)(comparable)


def metres(lat1, lon1, lat2, lon2) -> float:
    return math.hypot((lat1 - lat2) * 111_200, (lon1 - lon2) * 111_200 * math.cos(math.radians(lat1)))


def foi(entree: dict) -> str:
    """Sur quoi repose un arrêt livré. Sans mention, il vient d'une table publiée."""
    f = entree.get("fonde_sur")
    return TABLE if f is None else DEDUIT if f == "déduit" else VU


def construire(cible: Path, donnees: Path = DONNEES) -> None:
    lire = lambda n: json.loads((donnees / n).read_text(encoding="utf-8"))
    cible.unlink(missing_ok=True)
    db = sqlite3.connect(cible)
    db.executescript(SCHEMA)
    referentiel, stations = lire("referentiel.json")["lignes"], lire("app/NavigoStations.json")
    navigo = lire("app/NavigoLines.json")
    for ident, noms in SANS_PORTIQUE.items():
        referentiel[ident]["arrets"] = [a for a in referentiel[ident]["arrets"] if a[0] not in noms]

    # `connue` : l'app retrouve cette ligne d'elle-même dans NavigoLines.
    lignes = {}
    for l in navigo:
        lignes.setdefault(l["public_id"], (l["name"], l["mode"], l["background_color"], l["text_color"], 1))
    for l in stations["lines"]:
        lignes.setdefault(l["public_id"], (l["name"], l["mode"], l["background_color"], l["text_color"], 0))
    db.executemany("INSERT INTO lignes VALUES (?, ?, ?, ?, ?, ?)", [(i, *v) for i, v in lignes.items()])
    db.executemany("INSERT INTO courses VALUES (?, ?, ?, ?)", [
        (l["provider_id"], l["line_id"], l["mode"], l["public_id"]) for l in navigo
        if l["provider_id"] is not None and l["line_id"] is not None] + COURSES_DE_L_APP)
    par_course = defaultdict(set)
    for l in navigo:
        par_course[l["provider_id"], l["line_id"], l["mode"]].add(l["public_id"])

    par_nom = defaultdict(dict)
    for ident, l in referentiel.items():
        for rang, (nom, lat, lon, autres) in enumerate(l["arrets"]):
            formes = {comparable_vite(n) for n in (nom, *autres)}
            db.execute("INSERT INTO arrets VALUES (?, ?, ?, ?, ?, ?)", (ident, rang, nom, lat, lon, "|".join(sorted(formes))))
            for f in formes:
                par_nom[ident].setdefault(f, rang)

    def rang(ligne: str, nom: str, lat, lon) -> int | None:
        trouve = par_nom.get(ligne, {}).get(comparable_vite(nom))
        if trouve is None and lat and lon and ligne in referentiel:
            proche = min(((metres(lat, lon, a[1], a[2]), i) for i, a in enumerate(referentiel[ligne]["arrets"])),
                         default=(math.inf, None))
            trouve = proche[1] if proche[0] <= PRES else None
        return trouve

    de_l_exploitant = defaultdict(set)
    for (exploitant, _, mode), idents in par_course.items():
        de_l_exploitant[exploitant, mode] |= idents

    def des_courses(s: dict) -> set[str]:
        """Les lignes d'un arrêt que la table n'attache à aucune : par sa course ou, sans elle, par
        son nom parmi celles de l'exploitant. Le T6, le T3b et le câble ne sont rangés qu'ainsi."""
        if s["line_id"] is not None:
            return {i for e in annonceurs(s["provider_id"]) for i in par_course.get((e, s["line_id"], s["mode"]), ())}
        return {i for e in annonceurs(s["provider_id"]) for i in de_l_exploitant.get((e, s["mode"]), ())
                if comparable_vite(s["name"]) in par_nom.get(i, {})}

    couvre = lambda *v: db.execute("INSERT OR REPLACE INTO couverture VALUES (?, ?, ?, ?, ?, ?)", v)
    for i, s in enumerate(stations["stations"]):
        if not 0 <= s["location_id"] <= CODE_MAX:
            continue
        db.execute("INSERT INTO codes VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            i, s["provider_id"], s["mode"], s["location_id"], s["line_id"], s["name"], s["lat"], s["lon"]))
        for ident in {stations["lines"][k]["public_id"] for k in s["lines"]}:
            db.execute("INSERT INTO code_lignes VALUES (?, ?)", (i, ident))
            if (r := rang(ident, s["name"], s["lat"], s["lon"])) is not None:
                couvre(ident, r, s["provider_id"], s["mode"], s["location_id"], TABLE)
        for ident, nom in CODES_DE_L_APP.get((s["provider_id"], s["mode"], s["location_id"]), ()):
            couvre(ident, par_nom[ident][comparable_vite(nom)], s["provider_id"], s["mode"], s["location_id"], TABLE)
        for ident in () if s["lines"] else des_courses(s):
            if (r := rang(ident, s["name"], s["lat"], s["lon"])) is not None:
                couvre(ident, r, s["provider_id"], s["mode"], s["location_id"], TABLE)
    # Les arrêts livrés à part. Sans course, ils valent pour les lignes de l'exploitant qui portent ce nom.
    for s in lire("app/StopCorrections.json"):
        cle = s["provider_id"], s["mode"]
        idents = de_l_exploitant[cle] if s.get("line_id") is None else par_course[cle[0], s["line_id"], cle[1]]
        for ident in idents:
            r = rang(ident, s["name"], s.get("lat"), s.get("lon")) if s.get("line_id") is not None \
                else par_nom.get(ident, {}).get(comparable_vite(s["name"]))
            if r is not None:
                couvre(ident, r, s["provider_id"], s["mode"], s["location_id"], foi(s))
    db.executescript(INDEX)
    db.commit()
    db.execute("VACUUM")
    db.close()


def ouvrir(fichier: Path = FICHIER) -> sqlite3.Connection:
    """En lecture seule. Hors de l'image, où personne ne l'a construit, il se construit à côté."""
    if not fichier.exists():
        fichier = Path(tempfile.mkdtemp()) / "catalogue.db"
        construire(fichier)
    db = sqlite3.connect(f"file:{fichier}?mode=ro&immutable=1", uri=True)
    db.row_factory = sqlite3.Row
    return db


if __name__ == "__main__":
    construire(Path(sys.argv[1]) if sys.argv[1:] else FICHIER)
