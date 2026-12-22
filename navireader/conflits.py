"""Qui a raison quand les avis divergent.

Chaque appareil a une voix par arrêt, pesée selon la façon dont le nom a été choisi.
Plusieurs appareils d'accord font monter la confiance ; un valideur déréglé, lui,
éparpille ses voix sur des noms différents et ne rattrape pas le bon.
"""

from dataclasses import dataclass

A_CONFIRMER, CONFIRME, CONTESTE, TRANCHE = "a_confirmer", "confirme", "conteste", "tranche"
CONTRADICTEURS_POUR_ROUVRIR = 3


def poids(origine: str, gps: bool, ferre: bool, reconnu: bool, ligne_connue: bool) -> int:
    if not reconnu:
        return 1                                    # texte libre, même « confirmé »
    if origine in ("ligne", "communaute"):
        base = 3 if origine == "ligne" else 1
        return base + (1 if gps else 0)             # liste + GPS : le plus fiable
    if origine == "gps":
        if ferre:
            return 4                                # les gares sont à des kilomètres
        return 3 if ligne_connue else 2
    if origine == "manuelle":
        return 3 if gps else 2                      # tapé, mais reconnu
    return 1                                        # vieilles saisies sans origine


@dataclass(frozen=True)
class Candidat:
    nom: str
    score: int
    voix: int


@dataclass(frozen=True)
class Verdict:
    etat: str
    nom: str | None
    voix: int
    candidats: tuple[Candidat, ...]


def juger(candidats: list[Candidat], tranche: str | None = None, contre: int = 0) -> Verdict | None:
    """`tranche` : le nom choisi par la modération ; `contre` : les voix opposées reçues depuis."""
    rang = tuple(sorted(candidats, key=lambda c: (-c.score, -c.voix, c.nom)))
    if tranche is not None and contre < CONTRADICTEURS_POUR_ROUVRIR:
        voix = next((c.voix for c in rang if c.nom == tranche), 0)
        return Verdict(TRANCHE, tranche, voix, rang)
    if not rang:
        return None
    tete = rang[0]
    if len(rang) > 1 and tete.score < 2 * rang[1].score:
        return Verdict(CONTESTE, None, tete.voix, rang)
    return Verdict(CONFIRME if tete.voix >= 2 else A_CONFIRMER, tete.nom, tete.voix, rang)
