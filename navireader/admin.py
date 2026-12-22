"""La modération, depuis le VPS : docker exec navireader python -m navireader.admin …

Aucune route web n'y mène.

    liste [etat]           les arrêts (a_confirmer, confirme, conteste, tranche)
    signalements           les noms signalés
    trancher CLE NOM       impose un nom
    rouvrir CLE            rend l'arrêt au vote
    supprimer CLE [NOM]    efface un nom, ou tout l'arrêt
    exporter               les voix scellées, pour outils/moderation.py
    essai                  envoie un message d'essai sur Discord
    appliquer              lit sur l'entrée ce que outils/moderation.py a décidé
"""

import asyncio
import base64
import json
import sys
from pathlib import Path

import aiohttp

from .alertes import Discord
from .base import Base, semaine
from .config import Config


def main(args: list[str], base: Base, entree=sys.stdin, sortie=sys.stdout) -> int:
    dire = lambda *a, **k: print(*a, file=sortie, **k)
    match args:
        case ["liste", *etat]:
            for a, v, _ in base.verdicts():
                if v and (not etat or v.etat == etat[0]):
                    dire(f"{a['cle']}\t{v.etat}\t" + " / ".join(
                        f"{c.nom} ({c.voix} voix, {c.score})" for c in v.candidats))
        case ["signalements"]:
            for l in base.db.execute("SELECT cle, nom, COUNT(*) FROM signalements GROUP BY cle, nom ORDER BY 3 DESC"):
                dire(*l, sep="\t")
        case ["trancher", cle, nom]:
            n = base.db.execute("UPDATE arrets SET tranche = ?, tranche_semaine = ? WHERE cle = ?",
                                (nom, semaine(), cle)).rowcount
            dire("Tranché." if n else "Arrêt inconnu.")
            return 0 if n else 1
        case ["rouvrir", cle]:
            base.db.execute("UPDATE arrets SET tranche = NULL, tranche_semaine = NULL WHERE cle = ?", (cle,))
            base.balayer()
        case ["supprimer", cle, *nom]:
            n = (base.db.execute("DELETE FROM voix WHERE cle = ? AND nom = ?", (cle, nom[0])) if nom
                 else base.db.execute("DELETE FROM voix WHERE cle = ?", (cle,))).rowcount
            base.db.execute("UPDATE arrets SET tranche = NULL WHERE cle = ? AND (? IS NULL OR tranche = ?)",
                            (cle, nom[0] if nom else None, nom[0] if nom else None))
            base.balayer()
            dire(f"{n} voix effacée(s).")
        case ["exporter"]:
            for cle, tag, nom, scelle in base.db.execute("SELECT cle, tag, nom, scelle FROM voix"):
                dire(json.dumps({"cle": cle, "tag": tag.hex(), "nom": nom,
                                 "scelle": base64.b64encode(scelle).decode()}, ensure_ascii=False))
        case ["appliquer"]:
            d = json.load(entree)
            bannis = sum(base.db.execute("UPDATE appareils SET banni = 1 WHERE id = ?",
                                         (bytes.fromhex(i),)).rowcount for i in d["bannir"])
            voix = sum(base.db.execute("DELETE FROM voix WHERE cle = ? AND tag = ?",
                                       (c, bytes.fromhex(t))).rowcount for c, t in d["supprimer"])
            base.balayer()
            dire(f"{bannis} appareil(s) banni(s), {voix} voix effacée(s).")
        case _:
            dire(__doc__)
            return 2
    return 0


async def essai(webhook: str) -> bool:
    async with aiohttp.ClientSession() as s:
        return await Discord(webhook, s).essai()


if __name__ == "__main__":
    c = Config.lire()
    if sys.argv[1:] == ["essai"]:       # un message d'essai sur Discord
        bon = asyncio.run(essai(c.webhook))
        print("Message d'essai envoyé sur Discord." if bon else "Discord n'a pas accepté le message.")
        sys.exit(0 if bon else 1)
    sys.exit(main(sys.argv[1:], Base(Path(c.dossier) / "navireader.db", c.cle_base, c.cle_moderation, c.base_max_mo)))
