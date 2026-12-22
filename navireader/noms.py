"""Reconnaître un nom d'arrêt : fautes de frappe, accents, alias, texte libre."""

import json
import re
import unicodedata
from dataclasses import dataclass

from rapidfuzz import fuzz

LIAISONS = {"de", "du", "des", "d", "la", "le", "les", "l", "et", "en", "sur",
            "au", "aux", "a", "gare", "rer", "quai", "station", "arret"}

# Volontairement large : lettres, chiffres et la ponctuation des poteaux.
FORME = re.compile(r"[^\W_][\w '’ʼ\-–./()&,:+°\"«»!?]{1,79}")
REFUS = re.compile(
    r"https?|www\.|://|\.(?:com|fr|net|org|gg|io|me|xyz|ru)\b"   # liens
    r"|\d{5,}|(?:\d[ .\-]?){9,}"                                 # téléphones, identifiants
    r"|(.)\1{3,}",                                               # « aaaaaa »
    re.IGNORECASE)


def nettoyer(nom: str) -> str:
    nom = unicodedata.normalize("NFC", nom)
    # Caractères de contrôle, invisibles et de sens d'écriture.
    nom = "".join(" " if c.isspace() else c for c in nom
                  if c.isspace() or unicodedata.category(c)[0] != "C")
    return re.sub(r" +", " ", nom.replace("*", " ")).strip()


def mots(nom: str) -> list[str]:
    plat = "".join(c for c in unicodedata.normalize("NFKD", nom.casefold())
                   if not unicodedata.combining(c))
    return re.findall(r"[a-z0-9]+", plat)


def comparable(nom: str) -> str:
    return "".join(mots(nom))


def _nombres(nom: str) -> list[str]:
    return sorted(re.findall(r"\d+", nom))


def ressemblance(a: str, b: str) -> float:
    """De 0 à 100. Deux noms dont les nombres diffèrent ne sont jamais le même arrêt :
    « Aéroport d'Orly T4 » n'est pas une faute de frappe pour « T3 »."""
    if _nombres(a) != _nombres(b):
        return 0
    ca, cb = comparable(a), comparable(b)
    if not ca or not cb:
        return 0
    if ca == cb:
        return 100
    # Sans liaisons ni « Gare de » : « Croix de Berny RER » = « Gare de la Croix de Berny ».
    pa = [m for m in mots(a) if m not in LIAISONS]
    pb = [m for m in mots(b) if m not in LIAISONS]
    if pa and sorted(pa) == sorted(pb):
        return 99
    # Trop court pour distinguer une faute d'un autre nom.
    if min(len(ca), len(cb)) < 5:
        return 0
    return min(98, max(fuzz.ratio(ca, cb), fuzz.ratio(" ".join(sorted(pa)), " ".join(sorted(pb)))))


@dataclass(frozen=True)
class Arret:
    nom: str
    lat: float | None = None
    lon: float | None = None
    # Le nom vient du référentiel, sur la ligne ou sur le réseau ferré
    reconnu: bool = False


class Referentiel:
    SEUIL = 84
    MARGE = 4

    def __init__(self, chemin: str):
        with open(chemin, encoding="utf-8") as f:
            brut = json.load(f)
        self.lignes = brut["lignes"]
        self.fer = brut["fer"]
        self._fer = {comparable(n): n for n in self.fer}

    def ligne_connue(self, ligne: str | None) -> bool:
        return ligne in self.lignes

    def nom_ligne(self, ligne: str | None) -> str | None:
        return self.lignes[ligne]["nom"] if ligne in self.lignes else None

    @staticmethod
    def _meilleur(nom: str, candidats) -> tuple | None:
        """Le candidat le plus proche, s'il se détache des autres."""
        notes: dict[str, tuple[float, tuple]] = {}
        for officiel, variantes, lat, lon in candidats:
            note = max(ressemblance(nom, v) for v in variantes)
            if note >= Referentiel.SEUIL and note > notes.get(officiel, (0,))[0]:
                notes[officiel] = (note, (officiel, lat, lon))
        rang = sorted(notes.values(), key=lambda n: -n[0])
        if not rang or (rang[0][0] < 99 and len(rang) > 1
                        and rang[0][0] - rang[1][0] < Referentiel.MARGE):
            return None
        return rang[0][1]

    def resoudre(self, nom: str, ligne: str | None, ferre: bool) -> Arret | None:
        """L'arrêt que ce nom désigne ; le texte libre s'il a la forme d'un nom ; rien sinon."""
        nom = nettoyer(nom)
        if not nom or len(nom) > 80:
            return None
        if ligne in self.lignes:
            trouve = self._meilleur(nom, ((a[0], [a[0], *a[3]], a[1], a[2])
                                          for a in self.lignes[ligne]["arrets"]))
            if trouve:
                return Arret(*trouve, reconnu=True)
        if ferre:
            exact = self._fer.get(comparable(nom))
            trouve = ((exact, *self.fer[exact]) if exact else
                      self._meilleur(nom, ((n, [n], *p) for n, p in self.fer.items())))
            if trouve:
                return Arret(*trouve, reconnu=True)
        if not FORME.fullmatch(nom) or REFUS.search(nom) or sum(c.isalpha() for c in nom) < 2:
            return None
        return Arret(nom)
