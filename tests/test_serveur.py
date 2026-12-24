"""L'API de bout en bout, face à un faux iPhone et une fausse autorité Apple."""

import asyncio
import base64
import datetime as dt
import io
import json
import os
from hashlib import sha256

import cbor2
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from nacl.public import PrivateKey

from navireader import admin, attest
from navireader.app import SERVICE, TABLES, charger_tables, creer, numeroter
from navireader.base import Base
from navireader.config import Config, ConfigInvalide
from outils.moderation import bannir

APP = Config.app_id
PRIVEE = PrivateKey.generate()
MAINTENANT = dt.datetime.now(dt.UTC)
b64 = lambda b: base64.b64encode(b).decode()


def certificat(sujet, cle, emetteur, cle_emetteur, ca=False, ext=(), jours=30):
    nom = lambda n: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)])
    c = (x509.CertificateBuilder().subject_name(nom(sujet)).issuer_name(nom(emetteur))
         .public_key(cle.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(MAINTENANT - dt.timedelta(days=60)).not_valid_after(MAINTENANT + dt.timedelta(days=jours))
         .add_extension(x509.BasicConstraints(ca, None), True))
    for oid, v in ext:
        c = c.add_extension(x509.UnrecognizedExtension(oid, v), False)
    return c.sign(cle_emetteur, hashes.SHA256())


class Apple:
    def __init__(self):
        self.r, self.i = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1())
        self.racine = certificat("racine", self.r, "racine", self.r, True)
        self.inter = certificat("inter", self.i, "racine", self.r, True)
        self.pem = self.racine.public_bytes(serialization.Encoding.PEM)


APPLE = Apple()


class IPhone:
    def __init__(self):
        self.cle = ec.generate_private_key(ec.SECP256R1())
        self.point = self.cle.public_key().public_bytes(serialization.Encoding.X962,
                                                        serialization.PublicFormat.UncompressedPoint)
        self.id, self.n, self.secret = sha256(self.point).digest(), 0, os.urandom(32)

    def attestation(self, defi, apple=APPLE, app=APP, env=attest.PROD, compteur=0, jours=30):
        auth = (sha256(app.encode()).digest() + b"\x40" + compteur.to_bytes(4, "big")
                + env + b"\x00\x20" + self.id + b"cose")
        nonce = sha256(auth + sha256(defi.encode()).digest()).digest()
        feuille = certificat("feuille", self.cle, "inter", apple.i, jours=jours,
                             ext=[(attest.OID_NONCE, bytes.fromhex("3024a1220420") + nonce)])
        der = lambda c: c.public_bytes(serialization.Encoding.DER)
        return cbor2.dumps({"fmt": "apple-appattest", "authData": auth,
                            "attStmt": {"x5c": [der(feuille), der(apple.inter)], "receipt": b""}})

    def signer(self, corps, app=APP):
        self.n += 1
        auth = sha256(app.encode()).digest() + b"\x40" + self.n.to_bytes(4, "big")
        s = self.cle.sign(sha256(auth + sha256(corps).digest()).digest(), ec.ECDSA(hashes.SHA256()))
        return cbor2.dumps({"signature": s, "authenticatorData": auth})

    def arret(self, nom=None, code=12, origine="ligne", gps=False, **plus):
        a = {"exploitant": 236, "mode": "Bus urbain", "ligne": "C02684", "course": 7, "code": code} | plus
        a["tag"] = b64(sha256(self.secret + json.dumps([a[k] for k in sorted(a)]).encode()).digest())
        return a if nom is None else a | {"nom": nom, "origine": origine, "gps": gps}


class Banc:
    def __init__(self, dossier, **reglages):
        self.config = Config(cle_base=os.urandom(32), cle_defis=os.urandom(32),
                             cle_moderation=bytes(PRIVEE.public_key), dossier=str(dossier), **reglages)

    async def __aenter__(self):
        self.app = creer(self.config, APPLE.pem)
        self.c = TestClient(TestServer(self.app))
        await self.c.start_server()
        self.s = self.app[SERVICE]
        return self

    async def __aexit__(self, *_):
        await self.c.close()

    async def defi(self):
        return (await (await self.c.get("/v1/defi")).json())["defi"]

    async def inscrire(self, tel=None, **k):
        tel, d = tel or IPhone(), await self.defi()
        r = await self.c.post("/v1/appareils", json={"defi": d, "cle": b64(tel.id),
                                                     "attestation": b64(tel.attestation(d, **k))})
        return tel, r.status

    async def poster(self, tel, route, **d):
        corps = json.dumps({"defi": await self.defi(), **d}).encode()
        return await self.brut(tel, route, corps, tel.signer(corps))

    async def brut(self, tel, route, corps, signature):
        return await self.c.post(route, data=corps, headers={"X-Cle": b64(tel.id), "X-Signature": b64(signature)})

    async def envoyer(self, tel, *arrets):
        r = await self.poster(tel, "/v1/contributions", arrets=list(arrets))
        return r.status, await r.json()

    async def publies(self):
        self.s.publier()
        return json.loads(self.s.publie)["arrets"]

    def moderer(self, *args, entree=""):
        s = io.StringIO()
        b = Base(self.s.base.chemin, self.config.cle_base, self.config.cle_moderation)
        admin.main(list(args), b, io.StringIO(entree), s)
        b.db.close()
        return s.getvalue()


def joue(scenario):
    """Lance un scénario asynchrone sans dépendre d'un greffon pytest."""
    def test(tmp_path):
        asyncio.run(scenario(tmp_path))
    test.__name__, test.__doc__ = scenario.__name__, scenario.__doc__
    return test


@joue
async def test_un_seul_appareil_suffit_a_publier(tmp_path):
    async with Banc(tmp_path) as b:
        tel, statut = await b.inscrire()
        assert statut == 204
        assert await b.envoyer(tel, tel.arret("Cocteau")) == (200, {"gardes": 1, "refuses": 0})
        [a] = await b.publies()
        assert (a["nom"], a["etat"], a["voix"], a["l"]) == ("Cocteau", "a_confirmer", 1, "C02684")
        assert a["lat"] == pytest.approx(48.95133)


@joue
async def test_accord_puis_conflit_puis_arbitrage(tmp_path):
    async with Banc(tmp_path) as b:
        t = [(await b.inscrire())[0] for _ in range(5)]
        await b.envoyer(t[0], t[0].arret("Muette"))
        await b.envoyer(t[0], t[0].arret("Muette"))                   # la même voix ne compte qu'une fois
        assert (await b.publies())[0]["voix"] == 1
        await b.envoyer(t[1], t[1].arret("Muette", origine="gps", gps=True))
        assert (await b.publies())[0]["etat"] == "confirme"
        await b.envoyer(t[2], t[2].arret("Cocteau", gps=True))
        [a] = await b.publies()                                       # 6 contre 4
        assert a["etat"] == "conteste" and "nom" not in a and a["noms"] == ["Muette", "Cocteau"]
        await b.envoyer(t[3], t[3].arret("Muette"))                   # 9 contre 4
        assert (await b.publies())[0]["etat"] == "confirme"
        cle = "236|Bus urbain|C02684|12"
        b.moderer("trancher", cle, "Cocteau")
        assert (await b.publies())[0]["etat"] == "tranche"
        assert "Muette (3 voix, 9)" in b.moderer("liste")


@joue
async def test_changer_d_avis_puis_se_retirer(tmp_path):
    async with Banc(tmp_path) as b:
        tel, _ = await b.inscrire()
        await b.envoyer(tel, tel.arret("Muette"))
        await b.envoyer(tel, tel.arret("Cocteau"))
        assert [a["nom"] for a in await b.publies()] == ["Cocteau"]
        r = await b.poster(tel, "/v1/retrait", arrets=[tel.arret()])
        assert (await r.json()) == {"retires": 1} and await b.publies() == []


@joue
async def test_texte_libre(tmp_path):
    async with Banc(tmp_path) as b:
        tel, _ = await b.inscrire()
        s, r = await b.envoyer(
            tel,
            tel.arret("cocteu", 1, "manuelle"),                       # faute de frappe
            tel.arret("Dépôt des Tilleuls", 2, "manuelle"),           # inconnu, mais plausible
            tel.arret("viens sur https://spam.io", 3, "manuelle"),
            tel.arret("06 12 34 56 78", 4, "manuelle"),
            tel.arret("aaaaaaaa", 5, "manuelle"),
            tel.arret("<script>", 6, "manuelle"))
        assert (s, r) == (200, {"gardes": 2, "refuses": 4})
        assert [a["nom"] for a in await b.publies()] == ["Cocteau", "Dépôt des Tilleuls"]


@joue
async def test_faux_iphones_refuses(tmp_path):
    async with Banc(tmp_path) as b:
        for k in ({"apple": Apple()}, {"app": "AUTRE.app"}, {"env": attest.DEV}, {"compteur": 1}, {"jours": -1}):
            assert (await b.inscrire(**k))[1] == 401, k
        d = await b.defi()
        tel = IPhone()
        corps = {"cle": b64(tel.id), "attestation": b64(tel.attestation("autre défi"))}
        assert (await b.c.post("/v1/appareils", json=corps | {"defi": d})).status == 401
        assert (await b.c.post("/v1/appareils", json=corps | {"defi": "x" * 48})).status == 401
        assert (await b.envoyer(tel, tel.arret("Cocteau")))[0] == 401   # jamais inscrit


@joue
async def test_signature_rejeu_et_corps_modifie(tmp_path):
    async with Banc(tmp_path) as b:
        tel, _ = await b.inscrire()
        corps = json.dumps({"defi": await b.defi(), "arrets": [tel.arret("Cocteau")]}).encode()
        s = tel.signer(corps)
        assert (await b.brut(tel, "/v1/contributions", corps.replace(b"Cocteau", b"Muette!"), s)).status == 401
        assert (await b.brut(tel, "/v1/contributions", corps, s)).status == 200
        assert (await b.brut(tel, "/v1/contributions", corps, s)).status == 401   # rejeu
        autre = tel.signer(corps, app="AUTRE.app")
        assert (await b.brut(tel, "/v1/contributions", corps, autre)).status == 401


@joue
async def test_entrees_hostiles(tmp_path):
    async with Banc(tmp_path, requetes_appareil_minute=1000, requetes_ip_minute=1000) as b:
        tel, _ = await b.inscrire()
        bon = tel.arret("Cocteau")
        for mauvais in ({"code": -1}, {"code": True}, {"code": 1e3}, {"mode": "Avion"}, {"mode": []}, {"tag": "é"},
                        {"tag": ""}, {"nom": 3}, {"gps": 1}, {"origine": "admin"}, {"origine": {}}, {"ligne": {}},
                        {"exploitant": 10**30}, {"lat": 48.8}, {"ligne": None, "course": None}):
            assert (await b.envoyer(tel, bon | mauvais))[0] == 400, mauvais
        for lot in ([], [bon] * 101, "x", [None]):
            assert (await b.poster(tel, "/v1/contributions", arrets=lot)).status == 400
        assert (await b.c.post("/v1/contributions", data=b"[" * 60000)).status == 400
        assert (await b.c.post("/v1/contributions", data=b" " * 70000)).status == 413
        assert await b.publies() == []


@joue
async def test_quotas(tmp_path):
    async with Banc(tmp_path, arrets_par_jour=3, inscriptions_ip_heure=2, requetes_ip_minute=20) as b:
        tel, _ = await b.inscrire()
        assert (await b.envoyer(tel, *[tel.arret("Cocteau", i) for i in range(3)]))[0] == 200
        assert (await b.envoyer(tel, tel.arret("Cocteau", 9)))[0] == 429
        await b.inscrire()
        assert (await b.inscrire())[1] == 429
        assert {(await b.c.get("/v1/defi")).status for _ in range(25)} == {200, 429}
        autre = {"X-Forwarded-For": "1.2.3.4, 5.6.7.8"}
        assert (await b.c.get("/v1/defi", headers=autre)).status == 200


@joue
async def test_bannir_efface_tout_sans_que_le_serveur_sache_relier(tmp_path):
    async with Banc(tmp_path) as b:
        spam, _ = await b.inscrire()
        juste, _ = await b.inscrire()
        await b.envoyer(spam, *[spam.arret("Nul nul", i, "manuelle") for i in range(5)])
        await b.envoyer(juste, juste.arret("Cocteau", 1))
        export = [json.loads(l) for l in b.moderer("exporter").splitlines()]
        assert len({v["scelle"] for v in export}) == len({v["tag"] for v in export}) == 6   # rien ne se répète
        ident = b.s.base.appareil(spam.id)["id"]
        assert not any(ident in base64.b64decode(v["scelle"]) for v in export)
        ordres = bannir("236|Bus urbain|C02684|3", "Nul nul", export, bytes(PRIVEE))
        assert b.moderer("appliquer", entree=json.dumps(ordres)) == "1 appareil(s) banni(s), 5 voix effacée(s).\n"
        assert [a["nom"] for a in await b.publies()] == ["Cocteau"]
        assert await b.envoyer(spam, spam.arret("Encore")) == (403, {"erreur": "banni"})
        await b.inscrire(spam)                                         # se réinscrire n'y change rien
        assert (await b.envoyer(spam, spam.arret("Encore")))[0] == 403


@joue
async def test_remplir_un_arret_ne_le_ferme_pas(tmp_path):
    async with Banc(tmp_path) as b:
        for i in range(9):
            t, _ = await b.inscrire()
            await b.envoyer(t, t.arret(f"Faux {'abcdefghi'[i]}{'zyxwvutsr'[i]} lieu", origine="manuelle"))
        t, _ = await b.inscrire()
        await b.envoyer(t, t.arret("Cocteau", gps=True))
        assert (await b.publies())[0]["nom"] == "Cocteau"


@joue
async def test_base_chiffree_sauvegarde_et_plafond(tmp_path):
    async with Banc(tmp_path) as b:
        tel, _ = await b.inscrire()
        await b.envoyer(tel, tel.arret("Cocteau"))
        copie = b.s.base.sauvegarder(tmp_path / "s")
        for f in (b.s.base.chemin, copie):
            brut = f.read_bytes()
            assert b"SQLite format" not in brut and b"Cocteau" not in brut and b"CREATE" not in brut
        relue = Base(copie, b.config.cle_base, b.config.cle_moderation)
        assert relue.db.execute("SELECT nom FROM voix").fetchall() == [("Cocteau",)]
        with pytest.raises(Exception):
            Base(copie, os.urandom(32), b.config.cle_moderation)
    (tmp_path / "p").mkdir()
    async with Banc(tmp_path / "p", base_max_mo=1, arrets_par_jour=10**6, ecritures_par_jour=10**6,
                    requetes_appareil_minute=10**6, requetes_ip_minute=10**6) as b:
        tel, _ = await b.inscrire()
        for i in range(200):
            s, r = await b.envoyer(tel, *[tel.arret("Cocteau", i * 100 + j) for j in range(100)])
            if s != 200:
                break
        assert (s, r) == (503, {"erreur": "plein"})
        assert b.s.base.chemin.stat().st_size <= 1024 * 1024
        assert (await b.poster(tel, "/v1/arrets")).status == 200         # la lecture continue


@joue
async def test_discord_groupe_melange_et_neutralise(tmp_path):
    recus = []

    async def recevoir(r):
        recus.append(await r.json())
        return web.Response(status=204)
    app = web.Application()
    app.router.add_post("/x", recevoir)
    faux = TestServer(app)
    await faux.start_server()
    async with Banc(tmp_path) as b:
        b.s.discord._url = str(faux.make_url("/x"))
        tel, _ = await b.inscrire()
        await b.envoyer(tel, tel.arret("Cocteau", gps=True), tel.arret("Chez *moi_", 2, "manuelle"))
        await b.envoyer(tel, tel.arret("Cocteau", gps=True))            # déjà connu : pas de nouvelle alerte
        assert recus == []
        assert await b.s.discord.essai() and "en ligne" in recus.pop()["content"]
        await b.s.discord.vider()
        [m] = recus
        assert m["allowed_mentions"] == {"parse": []} and "2 nouveauté(s)" in m["content"]
        assert "**Cocteau**" in m["content"] and "liste + GPS" in m["content"]
        assert "Chez moi\\_" in m["content"] and "hors référentiel" in m["content"]
    await faux.close()


@joue
async def test_cache_etag_et_signalement(tmp_path):
    async with Banc(tmp_path) as b:
        tel, _ = await b.inscrire()
        await b.envoyer(tel, tel.arret("Cocteau"))
        await b.publies()
        r = await b.poster(tel, "/v1/arrets")
        assert (await r.json())["arrets"][0]["nom"] == "Cocteau" and r.headers["Cache-Control"] == "no-store"
        assert (await b.poster(tel, "/v1/arrets", etag=r.headers["ETag"])).status == 204
        r = await b.poster(tel, "/v1/signalements", arret=tel.arret(), nom="Cocteau")
        assert r.status == 204 and "Cocteau\t1" in b.moderer("signalements")


@joue
async def test_la_liste_ne_se_lit_pas_depuis_le_web(tmp_path):
    """Publique, elle montrait les quartiers des premiers utilisateurs."""
    async with Banc(tmp_path) as b:
        tel, _ = await b.inscrire()
        await b.envoyer(tel, tel.arret("Cocteau"))
        await b.publies()
        corps = json.dumps({"defi": await b.defi()}).encode()
        for r in (await b.c.get("/v1/arrets.json"), await b.c.get("/v1/arrets"), await b.c.post("/v1/arrets"),
                  await b.c.post("/v1/arrets", data=corps),                                  # sans signature
                  await b.brut(IPhone(), "/v1/arrets", corps, IPhone().signer(corps)),       # appareil inconnu
                  await b.brut(tel, "/v1/arrets", corps, IPhone().signer(corps))):           # signature d'un autre
            assert r.status in (400, 401, 404, 405) and "Cocteau" not in await r.text()
        signature = tel.signer(corps)
        assert (await b.brut(tel, "/v1/arrets", corps, signature)).status == 200
        assert (await b.brut(tel, "/v1/arrets", corps, signature)).status == 401             # rejouée


@joue
async def test_tables_servies_a_l_app(tmp_path):
    async with Banc(tmp_path) as b:
        tel, _ = await b.inscrire()
        assert (await b.c.post("/v1/donnees")).status == 400
        assert (await b.poster(tel, "/v1/donnees")).status == 400
        d = await (await b.poster(tel, "/v1/donnees", connues={})).json()
        assert {"Prix", "Tariffs", "StopCorrections"} <= set(d["noms"]) and set(d["tables"]) == set(d["noms"])
        assert d["patch"]["numero"] == 1 and dt.date.fromisoformat(d["patch"]["date"])
        # Seule la table périmée revient ; l'empreinte est celle des octets du fichier.
        connues = {n: sha256(t.encode()).hexdigest() for n, t in d["tables"].items()}
        r = await (await b.poster(tel, "/v1/donnees", connues=connues | {"Prix": "vieille", "Inconnue": "x"})).json()
        assert list(r["tables"]) == ["Prix"] and r["tables"]["Prix"] == (TABLES / "Prix.json").read_text()
        # Toutes les tables arrivent au caractère près, coupures de 64 Ko comprises.
        assert d["tables"] == {f.stem: f.read_text(encoding="utf-8") for f in TABLES.glob("*.json")}
        assert (await (await b.poster(tel, "/v1/donnees", connues=connues)).json())["tables"] == {}


@joue
async def test_probleme_signale_part_sur_discord(tmp_path):
    recus = []

    async def discord(r):
        d = await r.post() if r.content_type.startswith("multipart") else None
        recus.append((json.loads(d["payload_json"]) if d else await r.json(),
                      [(v.filename, v.file.read()) for k, v in d.items() if k != "payload_json"] if d else []))
        return web.Response(status=panne or 204)

    panne = 0
    app = web.Application(client_max_size=10 ** 8)
    app.router.add_post("/x", discord)
    async with TestServer(app) as faux, Banc(tmp_path, requetes_ip_minute=1000) as b:
        b.s.discord._url_problemes = str(faux.make_url("/x"))
        tel, _ = await b.inscrire()
        base = dict(sorte="arret", texte="@everyone **Mauvais** arrêt", contact="", environnement={"App": "1.0 (100)", "Système": "iOS 27"})
        carte = b'{"cardID": 1}'
        passe, image = {"type": "metropass", "contenu": b64(carte)}, {"type": "jpg", "contenu": b64(b"\xff\xd8\xff1")}
        assert (await b.poster(tel, "/v1/problemes", **base)).status == 204
        [(m, f)] = recus
        assert m["allowed_mentions"] == {"parse": []} and f == [] and "Mauvais arrêt" in m["embeds"][0]["title"]
        assert m["embeds"][0]["description"] == r"\@everyone \*\*Mauvais\*\* arrêt" and len(m["embeds"][0]["fields"]) == 2
        r = await b.poster(tel, "/v1/problemes", **base, fichiers=[passe, passe, image])
        assert r.status == 204 and recus[1][1] == [("pass-1.metropass", carte), ("pass-2.metropass", carte), ("capture-3.jpg", b"\xff\xd8\xff1")]
        for faux_champ in ({"sorte": "x"}, {"sorte": []}, {"texte": " "}, {"texte": "a" * 1501}, {"environnement": 3}, {"environnement": {"App": 3}},
                           {"fichiers": [{"type": "exe", "contenu": b64(b"MZ")}]}, {"fichiers": [{"type": "jpg", "contenu": b64(b"MZ")}]},
                           {"fichiers": [passe | {"contenu": b64(b"{")}]}, {"fichiers": [{"type": [], "contenu": ""}]},
                           {"fichiers": [passe] * 11}, {"fichiers": passe}):
            assert (await b.poster(tel, "/v1/problemes", **base | faux_champ)).status == 400, faux_champ
            tel, _ = await b.inscrire()         # le quota de requêtes par minute
        # Un inconnu n'obtient même pas qu'on lise son fichier ; les autres routes restent à 64 ko.
        assert (await b.c.post("/v1/problemes", data=b"x" * 10 ** 6, headers={"X-Cle": b64(b"0" * 32)})).status == 401
        assert (await b.poster(tel, "/v1/contributions", arrets=["x" * 100_000])).status == 413
        gros = b"\xff\xd8\xff" + bytes(4 * 1024 * 1024 - 3)
        assert (await b.poster(tel, "/v1/problemes", **base, fichiers=[{"type": "jpg", "contenu": b64(gros)}])).status == 204
        assert recus[-1][1] == [("capture-1.jpg", gros)]
        assert (await b.poster(tel, "/v1/problemes", **base, fichiers=[{"type": "jpg", "contenu": b64(gros)}, passe])).status == 400
        panne = 500
        assert (await b.poster(tel, "/v1/problemes", **base)).status == 502
        panne = 0
        assert [(await b.poster(tel, "/v1/problemes", **base)).status for _ in range(4)] == [204, 204, 204, 429]


def test_tables_lisibles_par_l_app():
    """Ce que l'app exige pour décoder chaque table : modifiées ici à la main, elles se vérifient ici."""
    lire = lambda n: json.loads((TABLES / f"{n}.json").read_text(encoding="utf-8"))
    code = lambda c: int(c, 16) if c.lower().startswith("0x") else int(c)
    prix, tarifs = lire("Prix"), lire("Tariffs")
    assert type(prix["annee"]) is int and prix["libertePlusRail"] > 0 and prix["libertePlusSurface"] > 0
    codes = [code(f["code"]) for f in prix["forfaits"]]
    assert len(codes) == len(set(codes)) and {0, 2} <= {code(f["code"]) for f in prix["forfaits"] if f.get("prix")}
    assert all(f["periode"] in ("jour", "semaine", "mois", "annee") and f.get("prix", 0) >= 0 for f in prix["forfaits"])
    # Un forfait se pousse en deux endroits : son nom dans Tariffs, son prix dans Prix.
    noms = [code(t["code"]) for t in tarifs["tariffs"]]
    assert all(t["name"] for t in tarifs["tariffs"]) and set(codes) <= set(noms) and len(noms) == len(set(noms))
    for nom, champs in {"StopCorrections": {"provider_id", "location_id", "mode", "name"},
                        "LineCorrections": {"provider_id", "line_id", "mode", "public_id"},
                        "GateCorrections": {"provider_id", "location_id", "gate"},
                        "CorrespondancesVoiePublique": {"nom", "gares"}}.items():
        assert all(champs <= set(x) for x in lire(nom)), nom


def test_le_patch_avance_quand_une_table_change(tmp_path):
    f, a, b = tmp_path / "patch.json", {"Prix": ("{}", "a")}, {"Prix": ("{}", "b")}
    assert [numeroter(t, f)["numero"] for t in (a, a, b, b, a)] == [1, 1, 2, 2, 3]


def test_table_abimee_refusee_au_demarrage(tmp_path):
    (tmp_path / "Prix.json").write_text("{")
    with pytest.raises(ValueError):
        charger_tables(tmp_path)


def test_secrets_exiges_et_jamais_affiches():
    with pytest.raises(ConfigInvalide) as e:
        Config.lire({"CLE_BASE": "secret-trop-court"})
    assert "secret-trop-court" not in str(e.value)
    c = Config.lire({k: "ab" * 32 for k in ("CLE_BASE", "CLE_DEFIS", "CLE_MODERATION_PUBLIQUE")}
                    | {"DISCORD_WEBHOOK": "https://discord.com/api/webhooks/1/jeton"})
    assert "jeton" not in repr(c) and "cle_base" not in repr(c)


def test_webhook_des_trois_versions_de_discord():
    """Un webhook copié depuis Discord Canary empêchait le serveur de démarrer."""
    cles = {k: "ab" * 32 for k in ("CLE_BASE", "CLE_DEFIS", "CLE_MODERATION_PUBLIQUE")}
    for hote in ("discord.com", "canary.discord.com", "ptb.discord.com"):
        url = f"https://{hote}/api/webhooks/1/jeton"
        assert Config.lire(cles | {"DISCORD_WEBHOOK": url}).webhook == url
    for faux in ("http://discord.com/api/webhooks/1/jeton", "https://discord.com.pirate.fr/api/webhooks/1/jeton",
                 "https://pirate-discord.com/api/webhooks/1/jeton", "https://discord.com/channels/1/jeton"):
        with pytest.raises(ConfigInvalide) as e:
            Config.lire(cles | {"DISCORD_WEBHOOK": faux})
        assert "jeton" not in str(e.value)
