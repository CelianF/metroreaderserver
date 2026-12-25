"""Le panneau de modération : https://navireader.transiplan.fr/admin

On n'y entre qu'avec une passkey, et une passkey ne s'enregistre qu'avec une clé à usage unique
tirée depuis le VPS (`python -m navireader.admin cle-panneau`) ou depuis le panneau déjà ouvert.
Les sessions vivent en mémoire : un redémarrage les ferme toutes.
"""

from __future__ import annotations

import datetime as dt
import hmac
import json
import os
import time
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from urllib.parse import urlsplit

from aiohttp import web

from . import catalogue, regles
from .alertes import echapper
from .base import maintenant
from .catalogue import DEDUIT, VU, listes
from .limites import Quota
from .noms import comparable, nettoyer
from .passkey import PasskeyRefusee, b64url, de_b64url, defi_annonce, verifier_connexion, verifier_creation

WEB = Path(__file__).with_name("web")
COOKIE = "__Host-panneau"
INACTIVITE, SESSION_MAX, DUREE_DEFI = 30 * 60, 12 * 3600, 300
ENTETES = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex, nofollow", "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "publickey-credentials-get=(self), publickey-credentials-create=(self)",
}
FER = ("Métro", "Train", "RER", "Transilien", "TER", "Funiculaire")


class Refus(Exception):
    def __init__(self, statut: int, message: str):
        self.statut, self.message = statut, message


class Panneau:
    def __init__(self, service):
        self.s, self.base = service, service.base
        self.origine = service.c.origine
        self.domaine = urlsplit(self.origine).hostname
        self.sessions: dict[bytes, list] = {}     # empreinte du jeton → [ouverture, dernier geste, personne]
        self.uses: dict[str, float] = {}                 # défis déjà servis, le temps qu'ils expirent
        self.q_cle = Quota(10, 3600)
        self.cat, self._lecteur = service.cat, None

    # ── Défis et sessions

    def defi(self, sorte: str) -> str:
        tete = int(time.time()).to_bytes(8, "big") + os.urandom(16)
        return b64url(tete + self._sceau(sorte, tete))

    def _sceau(self, sorte: str, tete: bytes) -> bytes:
        return hmac.digest(self.s.c.cle_defis, b"panneau|" + sorte.encode() + tete, "sha256")

    def consommer_defi(self, sorte: str, defi: str) -> None:
        brut, t = de_b64url(defi, 128), time.time()
        if len(brut) != 56 or not hmac.compare_digest(brut[24:], self._sceau(sorte, brut[:24])) \
                or not 0 <= t - int.from_bytes(brut[:8], "big") <= DUREE_DEFI or b64url(brut) in self.uses:
            raise PasskeyRefusee("défi")
        self.uses = {d: fin for d, fin in self.uses.items() if fin > t} | {b64url(brut): t + DUREE_DEFI + 1}

    def ouvrir(self, rep: web.Response, qui: str) -> web.Response:
        jeton, t = os.urandom(32), time.monotonic()
        self.sessions = {j: v for j, v in self.sessions.items() if self._vivante(v)}
        self.sessions[sha256(jeton).digest()] = [t, t, qui]
        rep.set_cookie(COOKIE, jeton.hex(), path="/", secure=True, httponly=True, samesite="Strict")
        return rep

    @staticmethod
    def _vivante(v: list) -> bool:
        t = time.monotonic()
        return t - v[0] < SESSION_MAX and t - v[1] < INACTIVITE

    @staticmethod
    def _empreinte(r: web.Request) -> bytes:
        try:
            return sha256(bytes.fromhex(r.cookies.get(COOKIE, ""))).digest()
        except ValueError:
            return b""

    def connecte(self, r: web.Request) -> str | None:
        """Qui parle, ou personne."""
        v = self.sessions.get(self._empreinte(r))
        if not v or not self._vivante(v):
            return None
        v[1] = time.monotonic()
        return v[2]

    # ── Routes

    def route(self, fonction, ouverte: bool = False):
        """Entoure une route de l'API : session exigée, envoi venu du panneau, erreurs lisibles."""
        async def traiter(r: web.Request) -> web.Response:
            try:
                d = {}
                if r.method == "POST":
                    # Le cookie est déjà SameSite=Strict ; l'origine ferme aussi la porte aux sous-domaines.
                    if r.headers.get("Origin") != self.origine or r.content_type != "application/json":
                        raise Refus(403, "Origine refusée.")
                    try:
                        d = json.loads(await r.read())
                    except (ValueError, RecursionError):
                        raise Refus(400, "Envoi illisible.")
                    if not isinstance(d, dict):
                        raise Refus(400, "Envoi illisible.")
                if not ouverte and not self.connecte(r):
                    raise Refus(401, "Session fermée.")
                r["qui"] = self.connecte(r)
                rep = fonction(r, d)
                rep = rep if isinstance(rep, web.StreamResponse) else web.json_response(rep)
            except Refus as e:
                rep = web.json_response({"message": e.message}, status=e.statut)
            except regles.RegleInvalide as e:
                rep = web.json_response({"message": str(e)}, status=422)
            except PasskeyRefusee:
                rep = web.json_response({"message": "Passkey refusée."}, status=401)
            rep.headers.update(ENTETES)
            return rep
        return traiter

    def brancher(self, app: web.Application) -> None:
        fichiers = {"/admin": ("index.html", "text/html"), "/admin/panneau.js": ("panneau.js", "text/javascript"),
                    "/admin/panneau.css": ("panneau.css", "text/css")}
        for chemin, (nom, sorte) in fichiers.items():
            corps = (WEB / nom).read_bytes()

            async def page(_, corps=corps, sorte=sorte):
                return web.Response(body=corps, content_type=sorte, charset="utf-8", headers=ENTETES)
            app.router.add_get(chemin, page)
        logos = {f.name: f.read_bytes() for f in (WEB / "logos").glob("*.svg")}

        async def logo(r):
            if (corps := logos.get(r.match_info["nom"])) is None:
                raise web.HTTPNotFound(headers=ENTETES)
            return web.Response(body=corps, content_type="image/svg+xml", headers={
                **ENTETES, "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
                "Cache-Control": "public, max-age=604800"})
        app.router.add_get("/admin/logos/{nom}", logo)
        app.router.add_get("/admin/", self._vers_admin)
        api = "/admin/api/"
        app.router.add_get(api + "porte", self.route(self.g_porte, ouverte=True))
        for nom, f in (("cle", self.p_cle), ("inscrire", self.p_inscrire), ("connecter", self.p_connecter)):
            app.router.add_post(api + nom, self.route(f, ouverte=True))
        for nom, f in (("arrets", self.g_arrets), ("lignes", self.g_lignes), ("ligne/{id}", self.g_ligne),
                       ("regles", self.g_regles), ("conflits", self.g_conflits), ("couverture", self.g_couverture), ("lire", self.g_lire),
                       ("acces", self.g_acces), ("export", self.g_export)):
            app.router.add_get(api + nom, self.route(f))
        for nom, f in (("trancher", self.p_trancher), ("rouvrir", self.p_rouvrir), ("supprimer", self.p_supprimer),
                       ("regle", self.p_regle), ("regle/retirer", self.p_retirer), ("publier", self.p_publier),
                       ("annuler", self.p_annuler), ("passkey", self.p_passkey), ("inviter", self.p_inviter),
                       ("passkey/oublier", self.p_oublier), ("sortir", self.p_sortir)):
            app.router.add_post(api + nom, self.route(f))

    async def _vers_admin(self, _):
        raise web.HTTPPermanentRedirect("/admin")

    def _dire(self, r, texte: str, discord: bool = False) -> None:
        self.base.noter(r["qui"], texte)
        if discord:
            self.s.discord.noter(f"{echapper(r['qui'])} : {echapper(texte)}")

    # ── La porte

    def passkeys(self) -> list:
        return self.base.db.execute("SELECT id, nom, cree FROM passkeys ORDER BY cree").fetchall()

    def g_porte(self, r, _):
        if self.connecte(r):
            return {"etat": "ouverte", "qui": self.connecte(r)}
        if self.base.cle_attendue():
            return {"etat": "cle", "passkey": bool(self.passkeys()), "defi": self.defi("connexion"), "domaine": self.domaine}
        if self.passkeys():
            return {"etat": "passkey", "defi": self.defi("connexion"), "domaine": self.domaine}
        return {"etat": "fermee"}

    def _creation(self, qui: str) -> dict:
        return {"rp": {"id": self.domaine, "name": "NaviReader"},
                # Un identifiant par personne : le trousseau remplacerait sinon une passkey par l'autre.
                "user": {"id": b64url(sha256(b"navireader|" + qui.encode()).digest()[:16]), "name": qui, "displayName": qui},
                "challenge": self.defi("creation"), "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True,
                                           "userVerification": "required"},
                "attestation": "none", "timeout": 120000,
                "excludeCredentials": [{"type": "public-key", "id": b64url(p[0])} for p in self.passkeys()]}

    def _cle(self, r, d) -> tuple[str, str]:
        """La clé saisie, et la personne à qui elle a été donnée."""
        cle = d.get("cle")
        if not self.q_cle.prendre(self.s.ip(r)):
            raise Refus(429, "Trop d'essais. Réessaie dans une heure.")
        if not isinstance(cle, str) or len(cle) > 64 or not (qui := self.base.cle_pour(cle)):
            raise Refus(401, "Clé fausse ou expirée.")
        return cle, qui

    def p_cle(self, r, d):
        return self._creation(self._cle(r, d)[1])

    def p_inscrire(self, r, d):
        """Enregistre une passkey : avec la clé secrète, ou depuis une session déjà ouverte."""
        dedans = r["qui"]
        cle, qui = (None, dedans) if dedans else self._cle(r, d)
        reponse = d.get("reponse")
        defi = defi_annonce(reponse)
        self.consommer_defi("creation", defi)
        ident, point, compteur = verifier_creation(reponse, defi, self.origine, self.domaine)
        if self.base.db.execute("SELECT 1 FROM passkeys WHERE id = ?", (ident,)).fetchone():
            raise Refus(409, "Cette passkey est déjà enregistrée.")
        if cle is not None and not self.base.consommer_cle(cle):
            raise Refus(401, "Clé fausse ou expirée.")
        self.base.db.execute("INSERT INTO passkeys VALUES (?, ?, ?, ?, ?)",
                             (ident, point, compteur, qui, maintenant()))
        r["qui"] = qui
        self._dire(r, "🔑 nouvelle passkey enregistrée", discord=True)
        rep = web.json_response({"ok": True})
        return rep if dedans else self.ouvrir(rep, qui)

    def p_connecter(self, r, d):
        reponse = d.get("reponse")
        defi = defi_annonce(reponse)
        self.consommer_defi("connexion", defi)
        ident = de_b64url(d.get("id"), 2048)
        p = self.base.db.execute("SELECT nom, point, compteur FROM passkeys WHERE id = ?", (ident,)).fetchone()
        if not p:
            raise PasskeyRefusee("inconnue")
        nouveau = verifier_connexion(reponse, defi, self.origine, self.domaine, *p[1:])
        self.base.db.execute("UPDATE passkeys SET compteur = ? WHERE id = ?", (nouveau, ident))
        return self.ouvrir(web.json_response({"ok": True}), p[0])

    def p_passkey(self, r, d):
        return self._creation(r["qui"])

    def p_inviter(self, r, d):
        """Une clé pour quelqu'un d'autre, montrée une seule fois."""
        nom = d.get("nom")
        if not isinstance(nom, str) or not 1 <= len(nom := nettoyer(nom)) <= 40:
            raise Refus(422, "Donne un prénom.")
        cle = self.base.nouvelle_cle(nom)
        self._dire(r, f"clé d'accès créée pour {nom}", discord=True)
        return {"cle": cle, "nom": nom}

    def p_oublier(self, r, d):
        if len(self.passkeys()) < 2:
            raise Refus(409, "C'est la dernière passkey : tu ne pourrais plus entrer.")
        n = self.base.db.execute("DELETE FROM passkeys WHERE id = ?", (de_b64url(d.get("id"), 2048),)).rowcount
        if n:
            # Une session ouverte avec elle ne doit pas lui survivre : seule reste celle-ci.
            garder = self._empreinte(r)
            self.sessions = {j: v for j, v in self.sessions.items() if j == garder}
            self._dire(r, "🔑 passkey retirée du panneau", discord=True)
        return self.g_acces(r, d)

    def g_acces(self, r, _):
        return {"qui": r["qui"], "passkeys": [{"id": b64url(i), "nom": n, "cree": c} for i, n, c in self.passkeys()],
                "journal": [{"date": d, "qui": q, "texte": t} for d, q, t in
                            self.base.db.execute("SELECT date, qui, texte FROM journal ORDER BY id DESC LIMIT 50")]}

    def p_sortir(self, r, _):
        self.sessions.pop(self._empreinte(r), None)
        rep = web.json_response({"ok": True})
        rep.del_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="Strict")
        return rep

    # ── Les arrêts de la communauté

    def g_arrets(self, *_):
        semaines = dict(self.base.db.execute("SELECT cle, MAX(semaine) FROM voix GROUP BY cle"))
        origines = {}
        for cle, nom, origine, gps in self.base.db.execute("SELECT DISTINCT cle, nom, origine, gps FROM voix"):
            origines.setdefault((cle, nom), set()).add("gps" if gps else origine)
        signales = {}
        for cle, nom, n in self.base.db.execute("SELECT cle, nom, COUNT(*) FROM signalements GROUP BY cle, nom"):
            signales[cle, nom] = n
        lecteur, arrets = self.lecteur_en_ligne(), []
        for a, v, lieux in self.base.verdicts():
            if v is None:
                continue
            officiel = lecteur.arret(a["exploitant"], a["course"], a["code"], a["mode"])
            arrets.append(a | {
                "etat": v.etat, "nom": v.nom, "exploitant_nom": lecteur.nom_exploitant(a["exploitant"]),
                "semaine": dt.datetime.fromtimestamp(semaines[a["cle"]] * 604800, dt.UTC).date().isoformat(),
                # Un nom livré depuis passe devant : cet envoi ne sert plus.
                "livre": officiel and officiel[0],
                "candidats": [{"nom": c.nom, "voix": c.voix, "score": c.score, "lat": lieux[c.nom][0], "lon": lieux[c.nom][1],
                               "origines": sorted(origines.get((a["cle"], c.nom), ())),
                               "signale": signales.get((a["cle"], c.nom), 0)} for c in v.candidats]})
        ordre = {"conteste": 0, "a_confirmer": 1, "confirme": 2, "tranche": 3}
        arrets.sort(key=lambda a: (bool(a["livre"]), ordre[a["etat"]], a["semaine"]))
        return {"arrets": arrets}

    def _arret(self, d) -> str:
        cle = d.get("cle")
        if not isinstance(cle, str) or not self.base.db.execute("SELECT 1 FROM arrets WHERE cle = ?", (cle,)).fetchone():
            raise Refus(404, "Cet arrêt n'existe plus.")
        return cle

    def p_trancher(self, r, d):
        cle, nom = self._arret(d), d.get("nom")
        if not isinstance(nom, str) or not 2 <= len(nom := nettoyer(nom)) <= 80:
            raise Refus(422, "Nom : de 2 à 80 caractères.")
        self.base.trancher(cle, nom)
        return self._modere(r, f"arrêt tranché : {nom} ({cle})")

    def p_rouvrir(self, r, d):
        cle = self._arret(d)
        self.base.rouvrir(cle)
        return self._modere(r, f"arrêt rouvert : {cle}")

    def p_supprimer(self, r, d):
        cle, nom = self._arret(d), d.get("nom")
        if nom is not None and not isinstance(nom, str):
            raise Refus(400, "Envoi illisible.")
        n = self.base.supprimer(cle, nom)
        return self._modere(r, f"envoi supprimé : {nom or 'tout'} ({cle}, {n} voix)")

    def _modere(self, r, texte: str):
        self._dire(r, texte)
        self.s.a_publier.set()
        return self.g_arrets()

    # ── Les règles

    def regles(self) -> list[tuple[dict, str]]:
        return [(json.loads(c), d) for c, d in self.base.db.execute("SELECT corps, date FROM regles ORDER BY date DESC, cle")]

    def lecteur(self, liste) -> regles.Lecteur:
        return regles.Lecteur(self.s.textes_livres | regles.tables_reglees(self.s.textes_livres, liste, self.cat), self.cat)

    def lecteur_en_ligne(self) -> regles.Lecteur:
        if self._lecteur is None or self._lecteur[0] is not self.s.tables:
            self._lecteur = self.s.tables, regles.Lecteur({n: self.s.tables[n][0] for n in regles.TABLES.values()}, self.cat)
        return self._lecteur[1]

    def g_regles(self, *_):
        liste, publiees = self.regles(), self.s.regles_publiees()
        en_ligne = {regles.cle(r): r for r, _ in publiees}
        ici = {regles.cle(r) for r, _ in liste}
        def etat(r):
            avant = en_ligne.get(regles.cle(r))
            return "nouvelle" if avant is None else "en ligne" if avant == r else "modifiee"
        lecteur = self.lecteur_en_ligne()
        def habiller(r, date, e):
            return r | {"cle": regles.cle(r), "date": date, "etat": e, "exploitant_nom": lecteur.nom_exploitant(r["exploitant"])}
        dernieres = self.base.db.execute(
            "SELECT date, annulee, json_array_length(regles) FROM publications ORDER BY id DESC LIMIT 10").fetchall()
        return {"regles": [habiller(r, d, etat(r)) for r, d in liste]
                + [habiller(r, d, "retiree") for r, d in publiees if regles.cle(r) not in ici],
                "patch": self.s.patch, "publications": [{"date": d, "annulee": bool(a), "regles": n} for d, a, n in dernieres]}

    def p_regle(self, r, d):
        neuve, avant = regles.lire(d.get("regle")), d.get("avant")
        autres = [(x, date) for x, date in self.regles() if regles.cle(x) not in (regles.cle(neuve), avant)]
        note = self.lecteur([*autres, (neuve, maintenant()[:10])]).controler(neuve)
        if d.get("essai"):
            return {"note": note}
        db = self.base.db
        db.execute("BEGIN IMMEDIATE")
        try:
            if isinstance(avant, str):
                db.execute("DELETE FROM regles WHERE cle = ?", (avant,))
            db.execute("INSERT OR REPLACE INTO regles VALUES (?, ?, ?)",
                          (regles.cle(neuve), json.dumps(neuve, ensure_ascii=False), maintenant()[:10]))
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        self._dire(r, f"règle enregistrée : {self._decrire(neuve)}")
        return self.g_regles() | {"note": note}

    def _decrire(self, r: dict) -> str:
        l = self.cat.execute("SELECT nom FROM lignes WHERE id = ?", (r.get("ligne"),)).fetchone()
        ou = [f"exploitant {r['exploitant']}", r.get("mode"), None if r.get("course") is None else f"course {r['course']}",
              None if r.get("code") is None else f"code {r['code']}"]
        return f"{f'ligne {l[0]}' if l else r['nom']} ({', '.join(x for x in ou if x)})"

    def p_retirer(self, r, d):
        for x, _ in self.regles():
            if regles.cle(x) == d.get("cle"):
                self.base.db.execute("DELETE FROM regles WHERE cle = ?", (d["cle"],))
                self._dire(r, f"règle retirée : {self._decrire(x)}")
        return self.g_regles()

    def p_publier(self, r, d):
        liste = self.regles()
        if liste == self.s.regles_publiees():
            raise Refus(409, "Rien de nouveau à publier.")
        # Essayées avant d'être enregistrées : une règle illisible ne doit pas atteindre l'app.
        regles.tables_reglees(self.s.textes_livres, liste, self.cat)
        self.base.db.execute("INSERT INTO publications (date, regles) VALUES (?, ?)",
                             (maintenant(), json.dumps(liste, ensure_ascii=False)))
        self.s.regler()
        self._dire(r, f"🚀 patch {self.s.patch['numero']} publié, {len(liste)} règle{'s' if len(liste) > 1 else ''} en ligne", discord=True)
        return self.g_regles()

    def p_annuler(self, r, d):
        """Revient à la publication d'avant. Les règles annulées restent en brouillon."""
        if not self.base.db.execute("UPDATE publications SET annulee = 1 WHERE id = "
                                    "(SELECT MAX(id) FROM publications WHERE annulee = 0)").rowcount:
            raise Refus(409, "Aucune publication à annuler.")
        self.s.regler()
        self._dire(r, f"↩️ dernière publication annulée, patch {self.s.patch['numero']}", discord=True)
        return self.g_regles()

    def g_export(self, *_):
        return web.Response(text=json.dumps({"regles": self.s.regles_publiees()}, ensure_ascii=False, indent=2),
                            content_type="application/json", charset="utf-8",
                            headers={"Content-Disposition": f'attachment; filename="regles-{dt.date.today()}.json"'})

    # ── Le catalogue

    def g_lignes(self, *_):
        courses = {}
        for l, e, c, m in self.cat.execute("SELECT ligne, exploitant, course, mode FROM courses ORDER BY exploitant, course"):
            courses.setdefault(l, []).append([e, c, m])
        lecteur = self.lecteur_en_ligne()
        return {"lignes": [[l["id"], l["nom"], l["mode"], l["fond"], l["encre"], courses.get(l["id"], [])]
                           for l in self.cat.execute("SELECT * FROM lignes ORDER BY nom")],
                "exploitants": {i: lecteur.nom_exploitant(i) for i in sorted(lecteur.exploitants)}}

    def _ajouts(self, ligne: str | None = None) -> dict[tuple[str, int], list]:
        """(ligne, rang) → les codes que les règles en ligne et les envois ajoutent aux tables."""
        ajouts, lecteur = {}, self.lecteur_en_ligne()

        def poser(nom, idents, *code):
            n = comparable(nom)
            for ident in idents:
                if ligne in (None, ident):
                    for rang, formes in self.cat.execute("SELECT rang, noms FROM arrets WHERE ligne = ?", (ident,)):
                        if n in formes.split("|"):
                            ajouts.setdefault((ident, rang), []).append(code)

        def ou_est(exploitant, course, code, mode):
            """Les lignes d'un code de gare : il vaut pour toutes celles qui s'y arrêtent."""
            if mode in regles.PAR_LIGNE or lecteur.lignes(exploitant, course, mode):
                return lecteur.lignes(exploitant, course, mode)
            famille = ("Métro", "Funiculaire") if mode == "Métro" else FER[1:]
            return [i for i, in self.cat.execute(
                f"SELECT id FROM lignes WHERE mode IN ({','.join('?' * len(famille))})", famille)]
        for r, _ in self.s.regles_publiees():
            if r["genre"] == "arret":
                poser(r["nom"], ou_est(r["exploitant"], r["course"], r["code"], r["mode"]),
                      r["exploitant"], r["mode"], r["code"], regles.FOIS[r["foi"]])
        for a, v, _ in self.base.verdicts():
            if v and v.nom:
                idents = [a["ligne"]] if a["ligne"] else ou_est(a["exploitant"], a["course"], a["code"], a["mode"])
                poser(v.nom, idents, a["exploitant"], a["mode"], a["code"], VU)
        return ajouts

    def _par_arret(self, ligne: str | None = None):
        """(ligne, rang, codes) pour chaque arrêt, un à la fois : tous ensemble, ils prendraient
        trente mégaoctets sur les 160 du conteneur."""
        ajouts = self._ajouts(ligne)
        ou, args = ("WHERE a.ligne = ?", (ligne,)) if ligne else ("", ())
        requete = self.cat.execute(f"""SELECT a.ligne, a.rang, c.exploitant, c.mode, c.code, c.foi FROM arrets a
            LEFT JOIN couverture c ON c.ligne = a.ligne AND c.rang = a.rang {ou} ORDER BY a.ligne, a.rang""", args)
        for (l, rang), codes in groupby(requete, key=lambda x: (x[0], x[1])):
            plus = ajouts.get((l, rang), [])
            vus = {c[:3] for c in plus}
            yield l, rang, [c for x in codes if x[2] is not None and (c := tuple(x[2:]))[:3] not in vus] + plus

    @staticmethod
    def _foi(codes: list) -> str:
        fois = {c[3] for c in codes}
        return VU if VU in fois else DEDUIT if fois == {DEDUIT} else "table"

    def _exploitants(self) -> tuple[dict[str, set[int]], dict[str, set[int]]]:
        """Par ligne : ceux qui l'exploitent, et parmi eux ceux qui comptent aujourd'hui. Une ligne
        passée en délégation garde ses anciens codes, qu'aucune carte n'écrit plus."""
        dsp = {i for i, e in self.lecteur_en_ligne().exploitants.items() if e.get("dsp")}
        tous = {}
        for l, e in self.cat.execute("SELECT DISTINCT ligne, exploitant FROM courses"):
            tous.setdefault(l, set()).add(e)
        return tous, {l: (e & dsp) or e for l, e in tous.items()}

    @staticmethod
    def _de(codes: list, exploitants: set[int] | None) -> list:
        """Ceux des codes que ces exploitants écrivent sur les cartes."""
        if exploitants is None:
            return codes
        tables = {t for e in exploitants for t in (e, *listes(e))}
        return [c for c in codes if c[0] in tables]

    def _actuels(self, ligne: str, mode: str | None, actuels: dict) -> set[int] | None:
        # Les trains et les trams changent de numéro sans que NavigoLines le suive : tout y compte.
        return actuels.get(ligne) if mode == "Bus urbain" else None

    def g_couverture(self, *_):
        tous, actuels = self._exploitants()
        modes = dict(tuple(x) for x in self.cat.execute("SELECT id, mode FROM lignes"))
        lignes, reseaux, connus = [], {}, self.lecteur_en_ligne().exploitants
        rangs = {None: 0, VU: 1, "table": 2, DEDUIT: 3}

        def compter(n, codes, exploitants):
            n[0] += 1
            if codes := self._de(codes, exploitants):
                n[rangs[self._foi(codes)]] += 1
        for ligne, arrets in groupby(self._par_arret(), key=lambda x: x[0]):
            if ligne not in modes:
                continue
            siens = self._actuels(ligne, modes[ligne], actuels)
            n, chez = [0] * 4, {e: [0] * 4 for e in tous.get(ligne, ()) if e in connus}
            for _, _, codes in arrets:
                compter(n, codes, siens)
                for e, ne in chez.items():
                    compter(ne, codes, {e})
            lignes.append([ligne, *n])
            for e, ne in chez.items():
                r = reseaux.setdefault(e, [0, 0, 0, 0, []])
                r[:4] = [x + y for x, y in zip(r, ne)]
                r[4].append(ligne)
        return {"lignes": lignes, "exploitants": [
            [e, self.lecteur_en_ligne().nom_exploitant(e), connus[e].get("dsp"), *r] for e, r in sorted(reseaux.items())]}

    def g_ligne(self, r, _):
        ident = r.match_info["id"]
        couv, (_, actuels) = {rang: codes for _, rang, codes in self._par_arret(ident)}, self._exploitants()
        l = self.cat.execute("SELECT mode FROM lignes WHERE id = ?", (ident,)).fetchone()
        if not l:
            raise Refus(404, "Ligne inconnue.")
        exploitants, arrets = self._actuels(ident, l["mode"], actuels), []
        for rang, nom, lat, lon in self.cat.execute(
                "SELECT rang, nom, lat, lon FROM arrets WHERE ligne = ? ORDER BY rang", (ident,)):
            codes = couv[rang]
            ici = self._de(codes, exploitants)
            arrets.append({"nom": nom, "lat": lat, "lon": lon, "codes": ici, "foi": self._foi(ici) if ici else None,
                           "anciens": len(codes) - len(ici)})
        return {"arrets": arrets}

    # ── Ce qui se contredit

    def g_conflits(self, *_):
        """Deux informations contraires sur la même chose : entre utilisateurs, entre eux et ce que
        l'app livre, ou à l'intérieur des tables."""
        lecteur = self.lecteur(self.regles())
        arrets = self.g_arrets()["arrets"]
        courses = []
        for e, c, m, idents in self.cat.execute(
                "SELECT exploitant, course, mode, group_concat(DISTINCT ligne) FROM courses "
                "GROUP BY exploitant, course, mode HAVING COUNT(DISTINCT ligne) > 1"):
            # Les anciens réseaux de bus n'écrivent plus rien : leurs doublons n'attendent personne.
            if (lecteur.exploitants.get(e, {}).get("dsp") or "Bus" not in m) and len(lues := lecteur.lignes(e, c, m)) > 1:
                courses.append({"exploitant": e, "exploitant_nom": lecteur.nom_exploitant(e), "course": c, "mode": m,
                                "lignes": sorted(lues)})
        gares = [{"exploitant": e, "mode": m, "code": c, "noms": sorted(noms.split("|"))} for e, m, c, noms in self.cat.execute(
            "SELECT exploitant, mode, code, group_concat(nom, '|') FROM (SELECT DISTINCT exploitant, mode, code, nom FROM codes "
            "WHERE mode IN ('Métro', 'Train')) GROUP BY exploitant, mode, code HAVING COUNT(*) > 1")]
        return {"votes": [a for a in arrets if a["etat"] == "conteste" and not a["livre"]],
                "livres": [a for a in arrets if a["livre"] and comparable(a["candidats"][0]["nom"]) != comparable(a["livre"])],
                "signales": [a for a in arrets if any(c["signale"] for c in a["candidats"])],
                "courses": courses, "gares": gares}

    def g_lire(self, r, _):
        """Ce que l'app afficherait : patch en ligne, et avec les brouillons."""
        q = lambda n, vide=True: _nombre(r.query.get(n), vide)
        exploitant, course, code, mode = q("exploitant", False), q("course"), q("code"), r.query.get("mode")
        if mode not in regles.MODES:
            raise Refus(422, "Choisis un mode.")
        def voir(l):
            return {"lignes": l.lignes(exploitant, course, mode), "exploitant": l.nom_exploitant(exploitant),
                    "arret": None if code is None else l.arret(exploitant, course, code, mode)}
        return {"en_ligne": voir(self.lecteur_en_ligne()), "brouillon": voir(self.lecteur(self.regles()))}


def _nombre(t: str | None, vide: bool) -> int | None:
    if not t and vide:
        return None
    if not t or not t.isascii() or not t.isdigit() or int(t[:9]) > 65535:
        raise Refus(422, "Des nombres de 0 à 65535.")
    return int(t)
