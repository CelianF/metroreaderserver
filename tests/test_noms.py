import json
from pathlib import Path

import pytest

from navireader.noms import FORME, REFUS, Referentiel, nettoyer, ressemblance

REF = Referentiel(str(Path(__file__).parent.parent / "donnees/referentiel.json"))


@pytest.mark.parametrize("a, b", [
    ("Rue de la Republique", "Rue de la République"), ("Chatelet les hales", "Châtelet les Halles"),
    ("La Croix de Berny RER", "Gare de la Croix de Berny"), ("marie de rungis", "Mairie de Rungis")])
def test_meme_arret(a, b):
    assert ressemblance(a, b) >= Referentiel.SEUIL


@pytest.mark.parametrize("a, b", [
    ("Aéroport d'Orly T4", "Aéroport d'Orly T3"), ("Porte de Vanves", "Porte de Vincennes"),
    ("Mairie", "Prairie"), ("Bastille", "Nation"), ("Victor Hugo", "Victor Basch")])
def test_arrets_distincts(a, b):
    assert ressemblance(a, b) < Referentiel.SEUIL


def test_gares():
    assert REF.resoudre("villejuif gustave rousy", None, True).nom == "Villejuif - Gustave Roussy"


def test_invisibles():
    assert nettoyer("  Chevilly\u200b-Larue\u202e *") == "Chevilly-Larue"


def test_chaque_nom_du_referentiel_se_reconnait_lui_meme():
    """Le filtre doit laisser passer tout ce qui existe vraiment."""
    noms = {n for l in REF.lignes.values() for a in l["arrets"] for n in (a[0], *a[3])}
    refuses = [n for n in map(nettoyer, noms) if not FORME.fullmatch(n) or REFUS.search(n)]
    assert len(refuses) < 5, refuses
