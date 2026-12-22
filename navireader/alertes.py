"""Prévenir la modération sur Discord.

Les nouveautés partent groupées et mélangées : envoyées une à une, dans l'ordre, elles
dessineraient sur Discord le trajet que la base s'interdit de garder. Rien n'y désigne
un appareil. L'adresse du webhook est un secret, elle n'est jamais journalisée.
"""

import json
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

    def __init__(self, webhook: str, session: aiohttp.ClientSession, problemes: str = ""):
        self._url, self._session = webhook, session
        self._url_problemes = problemes or webhook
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

    async def probleme(self, sorte: str, texte: str, contact: str, environnement: dict[str, str],
                       fichiers: list[tuple[str, bytes]]) -> bool:
        """Un problème signalé, envoyé seul et tout de suite. Rien n'y désigne l'appareil."""
        champs = [{"name": echapper(n), "value": echapper(v), "inline": True}
                  for n, v in ({"Contact": contact} | environnement).items() if v]
        corps = {"embeds": [{"title": sorte, "description": echapper(texte), "fields": champs, "color": 0xE67E22}],
                 "allowed_mentions": {"parse": []}}
        if not fichiers:
            return await self._envoyer(self._url_problemes, json=corps)
        envoi = aiohttp.FormData()
        envoi.add_field("payload_json", json.dumps(corps), content_type="application/json")
        for i, (nom, contenu) in enumerate(fichiers):
            envoi.add_field(f"files[{i}]", contenu, filename=nom, content_type="application/octet-stream")
        return await self._envoyer(self._url_problemes, data=envoi)

    async def _poster(self, contenu: str) -> bool:
        return await self._envoyer(self._url, json={"content": contenu, "allowed_mentions": {"parse": []}})

    async def _envoyer(self, url: str, **corps) -> bool:
        if not url:
            return False
        try:
            async with self._session.post(url, **corps,
                                          headers={"User-Agent": "NaviReader (https://github.com/CelianF/metroreaderserver, 1)"},
                                          timeout=aiohttp.ClientTimeout(total=15)) as r:
                if r.status >= 300:
                    journal.warning("Discord a répondu %s", r.status)
                return r.status < 300
        except Exception as e:  # le message d'une erreur aiohttp peut contenir l'URL
            journal.warning("Discord injoignable : %s", type(e).__name__)
            return False
