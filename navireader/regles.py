"""Les règles du panneau : quelle ligne, quel arrêt ou quel exploitant lire sur une carte.

Une règle s'écrit dans les tables que l'app lit déjà (LineCorrections, StopCorrections,
Providers) : elle ne sait donc rien faire qu'une version installée ne comprenne.
"""

import json
import sqlite3

from .catalogue import DEDUIT, VU, listes
from .noms import comparable, nettoyer

MODES = ("Bus urbain", "Bus interurbain", "Métro", "Tramway", "Train")
PAR_LIGNE = {"Bus urbain", "Bus interurbain", "Tramway"}
FOIS = {"validation observée": VU, "relevé": VU, "déduit": DEDUIT}
TABLES = {"ligne": "LineCorrections", "arret": "StopCorrections", "exploitant": "Providers"}
RATP = 3


class RegleInvalide(Exception):
    """Le message est montré tel quel dans le panneau."""


def _entier(d: dict, champ: str, mini: int, maxi: int, libelle: str, vide: bool = False) -> int | None:
    v = d.get(champ)
    if v is None and vide:
        return None
    if type(v) is not int or not mini <= v <= maxi:
        raise RegleInvalide(f"{libelle} : un nombre de {mini} à {maxi}.")
    return v


def _texte(d: dict, champ: str, maxi: int, libelle: str, mini: int = 0) -> str:
    v = d.get(champ) or ""
    if not isinstance(v, str) or not mini <= len(v := nettoyer(v)) <= maxi:
        raise RegleInvalide(f"{libelle} : de {mini} à {maxi} caractères.")
    return v


def lire(d) -> dict:
    """Une règle saisie, vérifiée et mise au propre."""
    if not isinstance(d, dict) or d.get("genre") not in TABLES:
        raise RegleInvalide("Type de règle inconnu.")
    genre = d["genre"]
    r = {"genre": genre, "exploitant": _entier(d, "exploitant", 1, 1023, "Exploitant")}
    if genre == "exploitant":
        return r | {"nom": _texte(d, "nom", 80, "Nom", 2)}
    if d.get("mode") not in MODES:
        raise RegleInvalide("Choisis un mode.")
    r["mode"] = d["mode"]
    r["course"] = _entier(d, "course", 0, 65535, "Course", vide=genre == "arret")
    if genre == "ligne":
        r["ligne"] = _texte(d, "ligne", 20, "Ligne", 1)
    else:
        r["code"] = _entier(d, "code", 0, 65535, "Code d'arrêt")
        r["nom"] = _texte(d, "nom", 80, "Nom", 2)
        lat, lon = d.get("lat"), d.get("lon")
        if (lat, lon) != (None, None):
            if type(lat) not in (int, float) or type(lon) not in (int, float) or not (47 < lat < 50.5 and 0 < lon < 5):
                raise RegleInvalide("Position hors d'Île-de-France.")
        r["lat"], r["lon"] = lat, lon
    if d.get("foi") not in FOIS:
        raise RegleInvalide("Dis d'où vient l'information.")
    return r | {"foi": d["foi"], "raison": _texte(d, "raison", 300, "Note")}


def cle(r: dict) -> str:
    """Ce que la règle vise. Deux règles de même clé se remplaceraient l'une l'autre."""
    vide = lambda v: "" if v is None else str(v)
    return "|".join((r["genre"], str(r["exploitant"]), r.get("mode", ""), vide(r.get("course")), vide(r.get("code"))))


def _entree(r: dict, date: str, cat: sqlite3.Connection) -> dict:
    if r["genre"] == "exploitant":
        return {"id": r["exploitant"], "name": r["nom"]}
    preuve = {"constate": date, "fonde_sur": r["foi"]} | ({"raison": r["raison"]} if r["raison"] else {})
    if r["genre"] == "arret":
        e = {"provider_id": r["exploitant"], "location_id": r["code"], "mode": r["mode"], "name": r["nom"]}
        if r["course"] is not None:
            e["line_id"] = r["course"]
        if r["lat"] is not None:
            e |= {"lat": r["lat"], "lon": r["lon"]}
        return e | preuve
    e = {"provider_id": r["exploitant"], "line_id": r["course"], "mode": r["mode"], "public_id": r["ligne"]} | preuve
    l = cat.execute("SELECT nom, fond, encre, connue FROM lignes WHERE id = ?", (r["ligne"],)).fetchone()
    if l and not l["connue"]:     # l'app ne la trouverait pas dans NavigoLines : la règle la décrit
        e |= {"name": l["nom"], "background_color": l["fond"], "text_color": l["encre"]}
    return e


def _vise(genre: str, e: dict) -> tuple:
    return {"exploitant": lambda: (e.get("id"),),
            "ligne": lambda: (e.get("provider_id"), e.get("line_id"), e.get("mode")),
            "arret": lambda: (e.get("provider_id"), e.get("location_id"), e.get("mode"), e.get("line_id"))}[genre]()


def _sens(genre: str, e: dict) -> tuple:
    """Ce que l'app en fera, sans les notes : de quoi voir qu'une règle est déjà livrée."""
    return {"exploitant": lambda: (e.get("name"), e.get("network"), e.get("operator")),
            "ligne": lambda: (e.get("public_id"),),
            "arret": lambda: (e.get("name"), e.get("lat"), e.get("lon"))}[genre]()


def appliquer(genre: str, table, regles: list[tuple[dict, str]], cat: sqlite3.Connection) -> bool:
    """Pose ces règles (et leur date) dans la table décodée. Rend vrai si elle a changé."""
    entrees = table["serviceProviders"] if genre == "exploitant" else table
    livrees = {}
    for e in entrees:
        livrees.setdefault(_vise(genre, e), e)
    neuves = [e for r, date in regles if r["genre"] == genre
              for e in [_entree(r, date, cat)]
              if (v := livrees.get(_vise(genre, e))) is None or _sens(genre, v) != _sens(genre, e)]
    visees = {_vise(genre, e) for e in neuves}
    if neuves:
        entrees[:] = [e for e in entrees if _vise(genre, e) not in visees] + neuves
    return bool(neuves)


def tables_reglees(textes: dict[str, str], regles: list[tuple[dict, str]], cat: sqlite3.Connection) -> dict[str, str]:
    """Les tables que ces règles changent, réécrites. Les autres gardent leur texte, à l'octet près."""
    sortie = {}
    for genre, nom in TABLES.items():
        if any(r["genre"] == genre for r, _ in regles):
            if nom not in textes:
                raise ValueError(f"{nom} n'est pas servie")
            table = json.loads(textes[nom])
            if appliquer(genre, table, regles, cat):
                sortie[nom] = json.dumps(table, ensure_ascii=False, separators=(",", ":"))
    return sortie


class Lecteur:
    """Lit une validation comme l'app : mêmes tables, même ordre. Les fonctions d'origine sont
    interpretRouteCandidates, interpretLocationId et NavigoStations.find."""

    def __init__(self, textes: dict[str, str], cat: sqlite3.Connection):
        self.cat = cat
        self.lignes_corrigees, self.arrets_corriges = {}, {}
        for e in json.loads(textes["LineCorrections"]):
            self.lignes_corrigees.setdefault(_vise("ligne", e), e["public_id"])
        for e in json.loads(textes["StopCorrections"]):
            self.arrets_corriges.setdefault(_vise("arret", e), e)
        self.exploitants = {}
        for e in json.loads(textes["Providers"])["serviceProviders"]:
            self.exploitants.setdefault(e["id"], e)

    def nom_exploitant(self, ident: int) -> str | None:
        e = self.exploitants.get(ident)
        return e and (e.get("network") or e.get("name"))

    def _chez(self, exploitant: int, course: int, mode: str) -> list[str]:
        for c in (course, course >> 8):
            if (l := self.lignes_corrigees.get((exploitant, c, mode))) is not None:
                return [l]
            trouvees = [r[0] for r in self.cat.execute(
                "SELECT DISTINCT ligne FROM courses WHERE exploitant = ? AND course = ? AND mode = ?", (exploitant, c, mode))]
            if trouvees:
                return trouvees
        return []

    def candidates(self, exploitant: int, course: int, mode: str) -> list[str]:
        e = self.exploitants.get(exploitant) or {}
        delegue = (e.get("operator") or e.get("name") or "").startswith("RATP Cap")
        return self._chez(exploitant, course, mode) or (self._chez(RATP, course, mode) if delegue else [])

    def lignes(self, exploitant: int, course: int | None, mode: str) -> list[str]:
        if course is None:
            return []
        if mode == "Train" and course in (16, 17, 26):
            return ["C01742"]
        if mode == "Train" and course in (18, 28):
            return ["C01743"]
        if mode == "Métro" and course == 29:
            return ["C01388"]
        return self.candidates(exploitant, course, mode)

    def _codes(self, table: int, code: int, mode: str):
        return self.cat.execute("SELECT id, course, nom, lat, lon FROM codes WHERE exploitant = ? AND mode = ? "
                                "AND code = ? ORDER BY id", (table, mode, code)).fetchall()

    def _dessert(self, ligne: str, arret, exploitant: int, mode: str) -> bool:
        if arret["course"] is not None:
            return ligne in self.candidates(exploitant, arret["course"], mode)
        if self.cat.execute("SELECT 1 FROM code_lignes WHERE id = ? AND ligne = ?", (arret["id"], ligne)).fetchone():
            return True
        nom = comparable(arret["nom"])
        return any(nom in n.split("|") for n, in self.cat.execute("SELECT noms FROM arrets WHERE ligne = ?", (ligne,)))

    def officiel(self, exploitant: int, course: int | None, code: int, mode: str) -> str | None:
        """Le nom de la table officielle, que l'app préfère à toute correction."""
        for table in listes(exploitant):
            for a in self._codes(table, code, mode):
                if a["course"] == course:
                    return a["nom"]
        if exploitant == RATP and course == 17:
            for a in self._codes(59, code ^ 0x8000, mode):
                if a["course"] == 17:
                    return a["nom"]
        for table in listes(exploitant):
            trouves = self._codes(table, code, mode)
            if course is None or mode not in PAR_LIGNE:
                if trouves:
                    return trouves[0]["nom"]
                continue
            lignes = self.candidates(exploitant, course, mode)
            for a in trouves:
                if any(self._dessert(l, a, exploitant, mode) for l in lignes):
                    return a["nom"]
        return None

    def arret(self, exploitant: int, course: int | None, code: int, mode: str) -> tuple[str, str] | None:
        """Le nom que l'app affichera, et d'où il vient. Rien : elle montrera le code."""
        if nom := self.officiel(exploitant, course, code, mode):
            return nom, "officiel"
        if course is not None:
            for c in (code, code ^ 0x8000) if exploitant == RATP and course == 17 else (code,):
                if e := self.arrets_corriges.get((exploitant, c, mode, course)):
                    return e["name"], "correction"
        if not any(self._codes(t, code, mode) for t in listes(exploitant)):
            if e := self.arrets_corriges.get((exploitant, code, mode, None)):
                return e["name"], "correction"
        return None

    def controler(self, r: dict) -> str | None:
        """Refuse une règle que l'app ignorerait ; rend une mise en garde s'il y a lieu."""
        if r["genre"] == "exploitant":
            if r["nom"].startswith("RATP Cap"):
                return "Un nom qui commence par « RATP Cap » fait aussi chercher ses lignes sous la RATP."
            return None
        if r["genre"] == "ligne":
            if not self.cat.execute("SELECT 1 FROM lignes WHERE id = ?", (r["ligne"],)).fetchone():
                raise RegleInvalide("Cette ligne n'est pas dans le catalogue de l'app.")
            lue = self.lignes(r["exploitant"], r["course"], r["mode"])
            if lue != [r["ligne"]]:
                raise RegleInvalide("L'app fixe déjà cette course elle-même : la règle n'aurait aucun effet.")
            return None
        lu = self.arret(r["exploitant"], r["course"], r["code"], r["mode"])
        if lu is None:
            raise RegleInvalide("Ce code existe déjà chez cet exploitant, sur une autre ligne : précise la course.")
        if lu[1] == "officiel" and comparable(lu[0]) != comparable(r["nom"]):
            raise RegleInvalide(f"La table officielle nomme déjà cet arrêt « {lu[0]} », et l'app la préfère : "
                                "la règle n'aurait aucun effet.")
        if lu[1] == "officiel":
            return "La table officielle donne déjà ce nom : la règle ne changera rien."
        if r["mode"] in PAR_LIGNE and r["course"] is None:
            return "Sans course, ce nom vaudra pour toutes les lignes de l'exploitant."
        return None
