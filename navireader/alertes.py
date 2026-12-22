"""Prévenir la modération sur Discord.

Les nouveautés partent groupées et mélangées : envoyées une à une, dans l'ordre, elles
dessineraient sur Discord le trajet que la base s'interdit de garder. Rien n'y désigne
un appareil. L'adresse du webhook est un secret, elle n'est jamais journalisée.
"""

import logging
import random
import re

import aiohttp

journal = logging.getLogger("navireader.alertes")
ETATS = {"a_confirmer": "à confirmer", "confirme": "confirmé", "conteste": "⚠️ contesté", "tranche": "tranché"}
ORIGINES = {"ligne": "liste", "gps": "GPS", "manuelle": "tapé", "communaute": "confirmation", "inconnue": "origine inconnue"}


def echapper(texte: str) -> str:
    return re.sub(r"([\\*_`~|>\[\]()#<@:-])", r"\\\1", texte)


class Discord:
    MAX_ATTENTE = 1000

    def __init__(self, webhook: str, session: aiohttp.ClientSession):
        self._url, self._session = webhook, session
        self._attente: list[str] = []
        self._perdues = 0

    def noter(self, texte: str) -> None:
        if not self._url:
            return
        if len(self._attente) < self.MAX_ATTENTE:
            self._attente.append(texte)
        else:
            self._perdues += 1

    def nouveaute(self, a: dict, ligne: str | None, etat: str) -> None:
        ou = f"ligne {echapper(ligne)}" if ligne else (f"course {a['course']}" if a["course"] is not None else a["mode"])
        origine = ORIGINES[a["origine"]] + (" + GPS" if a["gps"] and a["origine"] != "gps" else "")
        self.noter(f"**{echapper(a['nom'])}** · {ou} · exploitant {a['exploitant']} · code {a['code']} "
                   f"· {origine}{'' if a['reconnu'] else ' · hors référentiel'} · {ETATS[etat]}")

    async def vider(self) -> None:
        if not self._attente:
            return
        lot, self._attente = self._attente, []
        perdues, self._perdues = self._perdues, 0
        random.SystemRandom().shuffle(lot)
        morceaux, courant = [], f"🚏 {len(lot) + perdues} nouveauté(s)"
        for ligne in lot:
            if len(courant) + len(ligne) > 1900:
                morceaux.append(courant)
                courant = ""
            courant += "\n" + ligne
        morceaux.append(courant)
        for i, m in enumerate(morceaux[:5]):
            if i == 4 and len(morceaux) > 5:
                m = m[:1800] + "\n… la suite : `admin liste`"
            await self._poster(m)

    async def essai(self) -> bool:
        return await self._poster("🚏 NaviReader est en ligne : les nouveaux arrêts arriveront ici.")

    async def _poster(self, contenu: str) -> bool:
        try:
            async with self._session.post(self._url, json={"content": contenu, "allowed_mentions": {"parse": []}},
                                          headers={"User-Agent": "NaviReader (https://github.com/CelianF/metroreaderserver, 1)"},
                                          timeout=aiohttp.ClientTimeout(total=10)) as r:
                if r.status >= 300:
                    journal.warning("Discord a répondu %s", r.status)
                return r.status < 300
        except Exception as e:  # le message d'une erreur aiohttp peut contenir l'URL
            journal.warning("Discord injoignable : %s", type(e).__name__)
            return False
