"""L'API : https://navireader.transiplan.fr/v1/"""

import asyncio
import base64
import binascii
import contextlib
import datetime as dt
import gzip
import hmac
import json
import logging
import os
import time
import zlib
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

import aiohttp
from aiohttp import web
from sqlcipher3 import dbapi2 as sql

from . import catalogue, conflits, regles
from .alertes import Discord, echapper
from .attest import AttestationRefusee, RACINE_APPLE, verifier_assertion, verifier_attestation
from .base import Base
from .config import Config
from .devicecheck import DeviceCheck
from .limites import Quota, reseau
from .noms import Referentiel
from .panneau import Panneau

journal = logging.getLogger("navireader")

CORPS_MAX = 64 * 1024
LOT_MAX = 100
FICHIER_MAX = 4 * 1024 * 1024
# Les pièces jointes d'un problème signalé, en base64, et de quoi le décrire.
CORPS_PROBLEME_MAX = 6 * 1024 * 1024
PIECES_MAX = 10         # ce qu'un message Discord accepte
SORTES = {
    "arret": "🚏 Mauvais arrêt", "ligne": "🚌 Mauvaise ligne", "correspondance": "🔀 Correspondance ou trajet",
    "titre": "🎫 Forfait ou prix", "validite": "⏱️ Validité ou timer", "lecture": "📡 Lecture de la carte",
    "visuel": "💳 Visuel de la carte", "donnee": "🗂️ Donnée manquante", "bug": "🐛 Bug ou plantage",
    "idee": "💡 Idée", "autre": "💬 Autre",
}
DUREE_DEFI = 300
PAR_LIGNE = {"Bus urbain", "Bus interurbain", "Tramway"}
FERRES = {"Métro", "Train"}
MODES = PAR_LIGNE | FERRES
ORIGINES = {"gps", "ligne", "manuelle", "communaute", "inconnue"}
CHAMPS = {"exploitant", "mode", "ligne", "course", "code", "tag"}
REFERENTIEL = Path(__file__).parent.parent / "donnees/referentiel.json"
TABLES = Path(__file__).parent.parent / "donnees/app"


SERVICE = web.AppKey("service", object)


class Refus(Exception):
    def __init__(self, statut: int, erreur: str):
        self.statut, self.erreur = statut, erreur


def _entier(v, mini: int, maxi: int) -> int:
    if type(v) is not int or not mini <= v <= maxi:
        raise Refus(400, "champ")
    return v


def _b64(v, maxi: int) -> bytes:
    if not isinstance(v, str) or len(v) > maxi:
        raise Refus(400, "base64")
    try:
        return base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError):
        raise Refus(400, "base64")


def _texte(v, maxi: int, mini: int = 0) -> str:
    if not isinstance(v, str) or not mini <= len(v.strip()) <= maxi:
        raise Refus(400, "champ")
    return v.strip()


def _fichiers(liste) -> list[tuple[str, bytes]]:
    """Les pièces jointes d'un problème : des pass de l'app et une capture, 4 Mo en tout."""
    if not isinstance(liste, list) or len(liste) > PIECES_MAX:
        raise Refus(400, "fichier")
    pieces = []
    for i, x in enumerate(liste, 1):
        if not isinstance(x, dict):
            raise Refus(400, "fichier")
        contenu = _b64(x.get("contenu"), CORPS_PROBLEME_MAX)
        if x.get("type") == "jpg" and contenu.startswith(b"\xff\xd8\xff"):
            pieces.append((f"capture-{i}.jpg", contenu))
            continue
        try:
            bon = x.get("type") == "metropass" and isinstance(json.loads(contenu), dict)
        except (ValueError, RecursionError):
            bon = False
        if not bon:
            raise Refus(400, "fichier")
        pieces.append((f"pass-{i}.metropass", contenu))
    if sum(len(c) for _, c in pieces) > FICHIER_MAX:
        raise Refus(400, "fichier")
    return pieces


def charger_tables(dossier: Path) -> dict[str, tuple[str, str]]:
    """Les tables que le serveur tient à jour pour l'app : nom → (texte, empreinte).
    Un fichier illisible empêche de démarrer : mise-a-jour.sh revient alors en arrière."""
    tables = {}
    for f in sorted(dossier.glob("*.json")):
        texte = f.read_text(encoding="utf-8")
        # Chaque objet se réduit à « plein ou vide » : construits, ceux de NavigoStations
        # prendraient près de 100 Mo sur les 160 du conteneur.
        if not json.loads(texte, object_pairs_hook=bool):
            raise ValueError(f"{f.name} est vide")
        tables[f.stem] = (texte, sha256(texte.encode()).hexdigest())
    return tables


def numeroter(tables: dict[str, tuple[str, str]], fichier: Path) -> dict:
    """Le numéro et la date du patch, que l'app affiche : ils avancent quand un déploiement
    change une table, et le volume les garde d'un déploiement à l'autre."""
    empreinte = sha256(json.dumps({n: e for n, (_, e) in tables.items()}, sort_keys=True).encode()).hexdigest()
    try:
        d = json.loads(fichier.read_text())
        if d["empreinte"] == empreinte:
            return {"numero": int(d["numero"]), "date": str(d["date"])}
        numero = int(d["numero"]) + 1
    except FileNotFoundError:
        numero = 1
    patch = {"numero": numero, "date": dt.datetime.now(dt.UTC).date().isoformat()}
    neuf = fichier.with_suffix(".neuf")
    neuf.write_text(json.dumps(patch | {"empreinte": empreinte}))
    neuf.replace(fichier)
    return patch


class Service:
    def __init__(self, config: Config, racine: bytes = RACINE_APPLE):
        self.c, self.racine = config, racine
        self.base = Base(Path(config.dossier) / "navireader.db", config.cle_base,
                         config.cle_moderation, config.base_max_mo)
        self.ref = Referentiel(str(REFERENTIEL))
        self.q_ip = Quota(config.requetes_ip_minute, 60)
        self.q_inscription = Quota(config.inscriptions_ip_heure, 3600)
        self.q_appareil = Quota(config.requetes_appareil_minute, 60)
        self.q_arrets = Quota(config.arrets_par_jour, 86400)
        self.q_global = Quota(config.ecritures_par_jour, 86400)
        self.q_problemes = Quota(config.problemes_par_jour, 86400)
        self.q_problemes_global = Quota(config.problemes_total_jour, 86400)
        # Deux à la fois : les fichiers tiennent en mémoire le temps de partir, et elle est comptée.
        self.problemes = asyncio.Semaphore(2)
        self.a_publier = asyncio.Event()
        self.publie = self.publie_gz = self.etag = None
        self.livrees = charger_tables(TABLES)
        self.textes_livres = {n: self.livrees[n][0] for n in regles.TABLES.values()}
        self.cat = catalogue.ouvrir()
        self.plein = False
        # Peu d'assortiments différents : une version de l'app et un patch reçu en font un.
        self.paquet = lru_cache(maxsize=6)(self._paquet)
        self.regler()

    # ── Les tables de l'app

    def regles_publiees(self) -> list[tuple[dict, str]]:
        l = self.base.db.execute("SELECT regles FROM publications WHERE annulee = 0 ORDER BY id DESC LIMIT 1").fetchone()
        return [tuple(x) for x in json.loads(l[0])] if l else []

    def regler(self) -> None:
        """Pose les règles publiées depuis le panneau sur les tables livrées avec le serveur."""
        try:
            reglees = regles.tables_reglees(self.textes_livres, self.regles_publiees(), self.cat)
        except Exception:       # un déploiement qui change une table ne doit pas empêcher de servir
            journal.exception("règles du panneau ignorées")
            reglees = {}
        self.tables = self.livrees | {n: (t, sha256(t.encode()).hexdigest()) for n, t in reglees.items()}
        self.patch = numeroter(self.tables, Path(self.c.dossier) / "patch.json")
        self.paquet.cache_clear()

    # ── Publication

    def _paquet(self, voulues: tuple[str, ...]) -> bytes:
        """La réponse de /v1/donnees, déjà compressée. Une table peut peser 9 Mo : préparée à
        chaque demande, elle épuisait la mémoire dès cinq téléchargements à la fois. Découper le
        texte évite d'en tenir deux copies de plus."""
        z = zlib.compressobj(6, zlib.DEFLATED, 31)   # 31 : gzip
        tete = json.dumps({"version": 1, "patch": self.patch, "noms": list(self.tables)})
        sortie = [z.compress(f'{tete[:-1]}, "tables": {{'.encode())]
        for i, nom in enumerate(voulues):
            texte = self.tables[nom][0]
            sortie.append(z.compress(f'{", " if i else ""}{json.dumps(nom)}: "'.encode()))
            for d in range(0, len(texte), 65536):
                sortie.append(z.compress(json.dumps(texte[d:d + 65536], ensure_ascii=False)[1:-1].encode()))
            sortie.append(z.compress(b'"'))
        sortie += [z.compress(b"}}"), z.flush()]
        return b"".join(sortie)

    def publier(self) -> None:
        arrets = []
        for a, v, lieux in self.base.verdicts():
            if v is None:
                continue
            e = {"e": a["exploitant"], "m": a["mode"], "k": a["code"], "etat": v.etat, "voix": v.voix}
            if a["ligne"]:
                e["l"] = a["ligne"]
            if a["course"] is not None:
                e["c"] = a["course"]
            if v.nom is not None:
                e["nom"] = v.nom
                lat, lon = lieux.get(v.nom, (None, None))
                if lat is not None:
                    e["lat"], e["lon"] = lat, lon
            else:
                e["noms"] = [c.nom for c in v.candidats[:3]]
            arrets.append(e)
        self.publie = json.dumps({"version": 1, "licence": "ODbL-1.0", "arrets": arrets},
                                 ensure_ascii=False, separators=(",", ":")).encode()
        self.publie_gz = gzip.compress(self.publie, 6, mtime=0)
        self.etag = f'"{sha256(self.publie).hexdigest()[:20]}"'

    # ── Authentification

    def defi(self) -> str:
        tete = int(time.time()).to_bytes(8, "big") + os.urandom(12)
        return base64.urlsafe_b64encode(tete + hmac.digest(self.c.cle_defis, tete, "sha256")[:16]).decode()

    def verifier_defi(self, defi) -> None:
        try:
            brut = base64.urlsafe_b64decode(defi)
            bon = len(brut) == 36 and hmac.compare_digest(
                brut[20:], hmac.digest(self.c.cle_defis, brut[:20], "sha256")[:16])
        except Exception:
            bon = False
        if not bon or not 0 <= time.time() - int.from_bytes(brut[:8], "big") <= DUREE_DEFI:
            raise Refus(401, "defi")

    def ip(self, r: web.Request) -> str:
        # Caddy est la seule entrée : la dernière adresse est celle qu'il a vue lui-même.
        return reseau(r.headers.get("X-Forwarded-For", r.remote or "").split(",")[-1].strip())

    async def corps(self, r: web.Request) -> tuple[bytes, dict]:
        brut = await r.read()
        try:
            d = json.loads(brut)
        except (ValueError, RecursionError):
            raise Refus(400, "json")
        if not isinstance(d, dict):
            raise Refus(400, "json")
        self.verifier_defi(d.get("defi"))
        return brut, d

    async def signe(self, r: web.Request, banni_admis: bool = False) -> tuple[dict, dict]:
        """Le corps d'un envoi signé, et l'appareil qui l'a signé."""
        brut, d = await self.corps(r)
        cle_id = _b64(r.headers.get("X-Cle"), 64)
        appareil = self.base.appareil(cle_id)
        if not appareil:
            raise Refus(401, "inconnu")
        try:
            compteur = verifier_assertion(_b64(r.headers.get("X-Signature"), 4096), brut,
                                          appareil["point"], self.c.app_id, appareil["compteur"])
        except AttestationRefusee as e:
            raise Refus(401, "signature") from e
        if not self.base.avancer(cle_id, compteur):
            raise Refus(401, "signature")
        if not self.q_appareil.prendre(appareil["id"]):
            raise Refus(429, "trop")
        if appareil["banni"] and not banni_admis:
            await self.dc.bannir(d.get("jeton") if isinstance(d.get("jeton"), str) else None)
            raise Refus(403, "banni")
        return d, appareil

    # ── Lecture d'un arrêt

    def arret(self, x, champs: set[str]) -> tuple[dict, bytes]:
        if not isinstance(x, dict) or set(x) - champs:
            raise Refus(400, "champ")
        mode, ligne, course = x.get("mode"), x.get("ligne"), x.get("course")
        if not isinstance(mode, str) or mode not in MODES:
            raise Refus(400, "mode")
        exploitant, code = _entier(x.get("exploitant"), 1, 1023), _entier(x.get("code"), 0, 65535)
        course = None if course is None else _entier(course, 0, 65535)
        if ligne is not None and not isinstance(ligne, str):
            raise Refus(400, "champ")
        ligne = ligne if self.ref.ligne_connue(ligne) else None
        if mode in PAR_LIGNE:
            # Le code n'a de sens que le long d'une ligne.
            if ligne is None and course is None:
                raise Refus(400, "ligne")
            ou = ligne or f"c{course}"
        else:
            ou = ""
        tag = _b64(x.get("tag"), 64)
        if len(tag) != 32:
            raise Refus(400, "tag")
        return {"cle": f"{exploitant}|{mode}|{ou}|{code}", "exploitant": exploitant, "mode": mode,
                "ligne": ligne if mode in PAR_LIGNE else None,
                "course": course if mode in PAR_LIGNE else None,
                "code": code, "_ligne": ligne}, tag

    def liste(self, d: dict) -> list:
        l = d.get("arrets")
        if not isinstance(l, list) or not 1 <= len(l) <= LOT_MAX:
            raise Refus(400, "lot")
        return l

    # ── Routes

    async def r_arrets(self, r: web.Request) -> web.Response:
        """La liste, pour l'app seulement : tant que peu de gens partagent, la carte des arrêts
        nommés dessine leur quartier. Elle ne se lit donc pas depuis le web."""
        d, _ = await self.signe(r, banni_admis=True)    # un banni n'écrit plus, mais lit encore
        entetes = {"ETag": self.etag, "Cache-Control": "no-store"}
        if d.get("etag") == self.etag:
            return web.Response(status=204, headers=entetes)
        if "gzip" in r.headers.get("Accept-Encoding", ""):
            return web.Response(body=self.publie_gz, content_type="application/json",
                                headers=entetes | {"Content-Encoding": "gzip"})
        return web.Response(body=self.publie, content_type="application/json", headers=entetes)

    async def r_donnees(self, r: web.Request) -> web.Response:
        """Prix, forfaits, corrections… : les tables que l'app n'a pas dans cette version. Elle
        envoie l'empreinte des siennes ; les identiques ne voyagent pas."""
        d, _ = await self.signe(r, banni_admis=True)
        connues = d.get("connues")
        if not isinstance(connues, dict):
            raise Refus(400, "champ")
        corps = self.paquet(tuple(n for n, (_, e) in self.tables.items() if connues.get(n) != e))
        entetes = {"Cache-Control": "no-store", "Vary": "Accept-Encoding"}
        if "gzip" in r.headers.get("Accept-Encoding", ""):
            entetes["Content-Encoding"] = "gzip"
        else:
            corps = gzip.decompress(corps)
        return web.Response(body=corps, content_type="application/json", charset="utf-8", headers=entetes)

    async def r_defi(self, r):
        return web.json_response({"defi": self.defi()}, headers={"Cache-Control": "no-store"})

    async def r_sante(self, r):
        return web.json_response({"ok": True})

    async def r_appareils(self, r):
        if not self.q_inscription.prendre(self.ip(r)):
            raise Refus(429, "trop")
        _, d = await self.corps(r)
        cle_id = _b64(d.get("cle"), 64)
        try:
            point = verifier_attestation(_b64(d.get("attestation"), 32768), d["defi"].encode(), cle_id,
                                         self.c.app_id, dev=self.c.attest_dev, racine=self.racine)
        except AttestationRefusee as e:
            journal.info("attestation refusée : %s", e)
            raise Refus(401, "attestation") from e
        if await self.dc.banni(d.get("jeton") if isinstance(d.get("jeton"), str) else None):
            raise Refus(403, "banni")
        self.base.inscrire(cle_id, point)
        return web.Response(status=204)

    async def r_contributions(self, r):
        d, appareil = await self.signe(r)
        lot = self.liste(d)
        if self.plein:
            raise Refus(503, "plein")
        lus = []
        for x in lot:
            a, tag = self.arret(x, CHAMPS | {"nom", "origine", "gps"})
            if not isinstance(x.get("origine"), str) or x["origine"] not in ORIGINES or type(x.get("gps")) is not bool \
                    or not isinstance(x.get("nom"), str):
                raise Refus(400, "champ")
            lus.append((a, tag, x))
        if not self.q_arrets.prendre(appareil["id"], len(lus)):
            raise Refus(429, "quota")
        if not self.q_global.prendre("", len(lus)):
            raise Refus(503, "pause")
        gardes = 0
        for a, tag, x in lus:
            ferre = a["mode"] in FERRES
            trouve = self.ref.resoudre(x["nom"], a["_ligne"], ferre)
            if trouve is None:
                continue
            a |= {"nom": trouve.nom, "lat": trouve.lat, "lon": trouve.lon, "reconnu": trouve.reconnu,
                  "origine": x["origine"], "gps": x["gps"],
                  "poids": conflits.poids(x["origine"], x["gps"], ferre, trouve.reconnu, a["_ligne"] is not None)}
            try:
                suite = self.base.voter(a, tag, appareil["id"])
            except sql.DatabaseError as e:  # max_page_count atteint
                if "full" not in str(e):
                    raise
                self.plein = True
                raise Refus(503, "plein") from e
            gardes += suite != "plein"
            if suite in ("nouvelle", "voix"):
                self.a_publier.set()
            if suite == "nouvelle":
                _, v, _ = next(self.base.verdicts(a["cle"]))
                self.discord.nouveaute(a, self.ref.nom_ligne(a["_ligne"]), v.etat)
        return web.json_response({"gardes": gardes, "refuses": len(lus) - gardes})

    async def r_retrait(self, r):
        d, _ = await self.signe(r)
        paires = [(a["cle"], tag) for a, tag in (self.arret(x, CHAMPS) for x in self.liste(d))]
        n = self.base.retirer(paires)
        if n:
            self.a_publier.set()
        return web.json_response({"retires": n})

    async def r_signalements(self, r):
        d, _ = await self.signe(r)
        if not isinstance(d.get("nom"), str) or len(d["nom"]) > 80:
            raise Refus(400, "champ")
        a, tag = self.arret(d.get("arret"), CHAMPS)
        if self.base.signaler(a["cle"], d["nom"], tag):
            self.discord.noter(f"🚩 Signalé : **{echapper(d['nom'])}** · `{a['cle']}`")
        return web.Response(status=204)

    async def r_problemes(self, r):
        """« Signaler un problème » : relayé aussitôt sur Discord, rien n'en est gardé ici."""
        # Avant de lire plusieurs mégaoctets : seul un appareil inscrit peut les envoyer.
        if not self.base.appareil(_b64(r.headers.get("X-Cle"), 64)):
            raise Refus(401, "inconnu")
        try:
            async with asyncio.timeout(90), self.problemes:
                d, appareil = await self.signe(r.clone(client_max_size=CORPS_PROBLEME_MAX))
                if not isinstance(d.get("sorte"), str) or d["sorte"] not in SORTES:
                    raise Refus(400, "champ")
                texte = _texte(d.get("texte"), 1500, 3)
                contact = _texte(d.get("contact", ""), 60)
                environnement = d.get("environnement")
                if not isinstance(environnement, dict) or len(environnement) > 20:
                    raise Refus(400, "champ")
                environnement = {_texte(n, 30, 1): _texte(v, 60, 1) for n, v in environnement.items()}
                fichiers = _fichiers(d.get("fichiers", []))
                if not self.q_problemes.prendre(appareil["id"]):
                    raise Refus(429, "quota")
                if not self.q_problemes_global.prendre(""):
                    raise Refus(503, "pause")
                if not await self.discord.probleme(SORTES[d["sorte"]], texte, contact, environnement, fichiers):
                    raise Refus(502, "discord")
        except TimeoutError:
            raise Refus(503, "lent")
        return web.Response(status=204)

    # ── Tâches de fond

    async def _t_publier(self):
        version = self.base.version()
        while True:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self.a_publier.wait(), 30)
            nouvelle = self.base.version()
            if self.a_publier.is_set() or nouvelle != version:
                version = nouvelle
                self.a_publier.clear()
                self.publier()
                await asyncio.sleep(5)      # au plus une publication toutes les 5 s

    async def _t_discord(self):
        while True:
            await asyncio.sleep(self.c.digest_minutes * 60)
            await self.discord.vider()

    async def _t_entretien(self):
        alerte = False
        while True:
            self.base.entretenir()
            self.base.sauvegarder(Path(self.c.dossier) / "sauvegardes")
            part = self.base.occupation()
            self.plein = part >= 0.98
            if part >= 0.8 and not alerte:
                self.discord.noter(f"💾 Base remplie à {part:.0%}")
            alerte = part >= 0.8
            await asyncio.sleep(86400)

    async def _surveiller(self, nom, tache):
        """Une tâche de fond qui tombe repart, au lieu de s'éteindre en silence."""
        while True:
            try:
                await tache()
            except Exception:
                journal.exception("tâche %s", nom)
                await asyncio.sleep(60)

    async def vie(self, app):
        async with aiohttp.ClientSession() as session:
            self.discord = Discord(self.c.webhook, session, self.c.webhook_problemes)
            self.dc = DeviceCheck(self.c.dc_equipe, self.c.dc_cle_id, self.c.dc_cle_fichier,
                                  session, self.c.attest_dev)
            self.publier()
            taches = [asyncio.create_task(self._surveiller(t.__name__, t))
                      for t in (self._t_publier, self._t_discord, self._t_entretien)]
            yield
            for t in taches:
                t.cancel()
            await asyncio.gather(*taches, return_exceptions=True)
            await self.discord.vider()
            self.base.db.close()
            self.cat.close()


def creer(config: Config, racine: bytes = RACINE_APPLE) -> web.Application:
    s = Service(config, racine)

    @web.middleware
    async def garde(r: web.Request, handler):
        try:
            if r.path != "/v1/sante" and not s.q_ip.prendre(s.ip(r)):
                raise Refus(429, "trop")
            rep = await handler(r)
        except Refus as e:
            rep = web.json_response({"erreur": e.erreur}, status=e.statut)
        except web.HTTPException as e:
            rep = web.json_response({"erreur": "http"}, status=e.status)
        except Exception:
            journal.exception("erreur sur %s", r.match_info.route.resource)
            rep = web.json_response({"erreur": "serveur"}, status=500)
        rep.headers["X-Content-Type-Options"] = "nosniff"
        return rep

    app = web.Application(middlewares=[garde], client_max_size=CORPS_MAX)
    app[SERVICE] = s
    app.router.add_get("/v1/sante", s.r_sante)
    app.router.add_post("/v1/arrets", s.r_arrets)
    app.router.add_post("/v1/donnees", s.r_donnees)
    app.router.add_get("/v1/defi", s.r_defi)
    app.router.add_post("/v1/appareils", s.r_appareils)
    app.router.add_post("/v1/contributions", s.r_contributions)
    app.router.add_post("/v1/retrait", s.r_retrait)
    app.router.add_post("/v1/signalements", s.r_signalements)
    app.router.add_post("/v1/problemes", s.r_problemes)
    Panneau(s).brancher(app)
    app.cleanup_ctx.append(s.vie)
    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    config = Config.lire()
    # Pas de journal d'accès : il garderait les adresses IP.
    web.run_app(creer(config), port=config.port, access_log=None, print=None)


if __name__ == "__main__":
    main()
