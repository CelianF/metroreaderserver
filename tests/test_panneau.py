"""Le panneau, face à une fausse passkey."""

import asyncio
import json
import os
import time
from hashlib import sha256

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from nacl.public import PrivateKey

from navireader import catalogue, panneau, regles
from navireader.app import SERVICE, TABLES
from navireader.base import Base
from navireader.passkey import b64url
from outils import reporter_regles
from tests.test_serveur import Banc, IPhone

ORIGINE, DOMAINE = "https://navireader.transiplan.fr", "navireader.transiplan.fr"
API = "/admin/api/"
ORLY = {"genre": "arret", "exploitant": 236, "mode": "Bus urbain", "course": 197, "code": 245,
        "nom": "Porte d'Orléans", "lat": 48.823, "lon": 2.325, "foi": "validation observée", "raison": ""}


@pytest.fixture(scope="session", autouse=True)
def _catalogue(tmp_path_factory):
    f = tmp_path_factory.mktemp("cat") / "catalogue.db"
    catalogue.construire(f)
    avant, catalogue.FICHIER = catalogue.FICHIER, f
    ouvrir = catalogue.ouvrir
    catalogue.ouvrir = lambda: ouvrir(f)
    yield
    catalogue.FICHIER, catalogue.ouvrir = avant, ouvrir


class Passkey:
    def __init__(self):
        self.cle, self.id = ec.generate_private_key(ec.SECP256R1()), os.urandom(20)

    def _client(self, sorte, defi, origine):
        return json.dumps({"type": sorte, "challenge": defi, "origin": origine, "crossOrigin": False}).encode()

    def creer(self, defi, origine=ORIGINE, domaine=DOMAINE, drapeaux=0x45):
        p = self.cle.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: p[1:33], -3: p[33:]})
        auth = (sha256(domaine.encode()).digest() + bytes([drapeaux]) + bytes(4) + bytes(16)
                + len(self.id).to_bytes(2, "big") + self.id + cose)
        return {"clientDataJSON": b64url(self._client("webauthn.create", defi, origine)),
                "attestationObject": b64url(cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth}))}

    def signer(self, defi, origine=ORIGINE, domaine=DOMAINE, drapeaux=0x05, cle=None, sorte="webauthn.get"):
        client = self._client(sorte, defi, origine)
        auth = sha256(domaine.encode()).digest() + bytes([drapeaux]) + bytes(4)
        s = (cle or self.cle).sign(auth + sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64url(self.id), "reponse": {"clientDataJSON": b64url(client), "authenticatorData": b64url(auth),
                                                  "signature": b64url(s)}}


class Entree:
    """Un navigateur devant le panneau. Le banc est en http : le cookie Secure se porte à la main."""

    def __init__(self, banc):
        self.b, self.cookie = banc, None

    async def _finir(self, r):
        if panneau.COOKIE in r.cookies:
            self.cookie = r.cookies[panneau.COOKIE].value
        return r.status, (await r.json() if r.content_type == "application/json" else await r.text())

    def _entetes(self):
        return {"Cookie": f"{panneau.COOKIE}={self.cookie}"} if self.cookie else {}

    async def lire(self, route):
        return await self._finir(await self.b.c.get(API + route, headers=self._entetes()))

    async def dire(self, route, origine=ORIGINE, **d):
        return await self._finir(await self.b.c.post(API + route, json=d, headers=self._entetes() | {"Origin": origine}))

    async def inscrire(self, nom="Célian", cle=None):
        cle = cle or self.b.moderer("cle-panneau", nom).split("\n")[0]
        passkey = Passkey()
        s, options = await self.dire("cle", cle=cle)
        assert s == 200, options
        s, _ = await self.dire("inscrire", cle=cle, reponse=passkey.creer(options["challenge"]))
        assert s == 200
        return passkey


def lancer(f):
    asyncio.run(f())


def test_la_porte(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            n = Entree(b)
            assert (await n.lire("porte"))[1] == {"etat": "fermee"}
            # Rien ne se lit ni ne s'écrit sans session.
            for route in b.app.router.routes():
                chemin = route.resource.canonical
                if chemin.startswith(API) and chemin[len(API):] not in ("porte", "cle", "inscrire", "connecter"):
                    s, _ = await (n.dire if route.method == "POST" else n.lire)(chemin[len(API):].replace("{id}", "C01384"))
                    assert s == 401, chemin
            assert (await n.dire("cle", cle="AAAAA-AAAAA-AAAAA-AAAAA"))[0] == 401
            cle = b.moderer("cle-panneau", "Célian").split("\n")[0]
            assert (await n.lire("porte"))[1]["etat"] == "cle"
            p = await n.inscrire(cle=cle.lower().replace("-", " "))
            assert (await n.lire("porte"))[1] == {"etat": "ouverte", "qui": "Célian"}
            # La clé n'a servi qu'une fois, et sa page a disparu.
            autre = Entree(b)
            assert (await autre.dire("cle", cle=cle))[0] == 401
            etat = (await autre.lire("porte"))[1]
            assert etat["etat"] == "passkey"
            entree = p.signer(etat["defi"])
            assert (await autre.dire("connecter", **entree))[0] == 200
            assert (await autre.lire("arrets"))[0] == 200
            # Rejouée, la même réponse ne rouvre pas.
            assert (await Entree(b).dire("connecter", **entree))[0] == 401
            await autre.dire("sortir")
            assert (await autre.lire("arrets"))[0] == 401
    lancer(f)


def test_passkeys_refusees(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            n = Entree(b)
            p = await n.inscrire()
            async def essai(**k):
                x = Entree(b)
                return (await x.dire("connecter", **p.signer((await x.lire("porte"))[1]["defi"], **k)))[0]
            assert await essai() == 200
            assert await essai(origine="https://navireader.transiplan.fr.mechant.fr") == 401
            assert await essai(domaine="transiplan.fr") == 401
            assert await essai(drapeaux=0x01) == 401        # sans Face ID ni code
            assert await essai(sorte="webauthn.create") == 401
            assert await essai(cle=ec.generate_private_key(ec.SECP256R1())) == 401
            assert (await Entree(b).dire("connecter", **p.signer("AAAA")))[0] == 401
            assert (await Entree(b).dire("connecter", **p.signer(await b.defi())))[0] == 401     # un défi de l'app
            assert (await Entree(b).dire("connecter", id=None, reponse=[]))[0] == 401
            inconnue = Passkey().signer((await Entree(b).lire("porte"))[1]["defi"])
            assert (await Entree(b).dire("connecter", **inconnue))[0] == 401
            # Un défi de connexion ne crée pas de passkey, même avec une bonne clé.
            cle = b.moderer("cle-panneau", "Doc").split("\n")[0]
            defi = (await Entree(b).lire("porte"))[1]["defi"]
            assert (await Entree(b).dire("inscrire", cle=cle, reponse=Passkey().creer(defi)))[0] == 401
            # Ni une clé périmée.
            b.s.base.db.execute("UPDATE cle_panneau SET expire = ?", (int(time.time()) - 1,))
            assert (await Entree(b).dire("cle", cle=cle))[0] == 401
            # Un autre site ne peut pas écrire, même avec le cookie.
            assert (await n.dire("publier", origine="https://transiplan.fr"))[0] == 403
            r = await b.c.post(API + "publier", data="{}", headers=n._entetes() | {"Origin": ORIGINE})
            assert r.status == 403
    lancer(f)


def test_session_perimee(tmp_path, monkeypatch):
    async def f():
        async with Banc(tmp_path) as b:
            n = Entree(b)
            await n.inscrire()
            vrai = time.monotonic
            monkeypatch.setattr(panneau.time, "monotonic", lambda: vrai() + panneau.INACTIVITE + 1)
            assert (await n.lire("arrets"))[0] == 401
    lancer(f)


def test_essais_de_cle_comptes(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            n = Entree(b)
            assert [(await n.dire("cle", cle="faux"))[0] for _ in range(11)] == [401] * 10 + [429]
    lancer(f)


def test_deux_personnes(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            moi, doc = Entree(b), Entree(b)
            await moi.inscrire("Célian")
            s, i = await moi.dire("inviter", nom="Doc")
            assert s == 200 and i["nom"] == "Doc"
            await doc.inscrire(cle=i["cle"])
            assert (await doc.lire("porte"))[1]["qui"] == "Doc"
            await doc.dire("regle", regle=ORLY)
            acces = (await moi.lire("acces"))[1]
            assert {p["nom"] for p in acces["passkeys"]} == {"Célian", "Doc"}
            assert acces["journal"][0]["qui"] == "Doc"
            # Retirer Doc ferme aussi sa session ; la dernière passkey, elle, reste.
            ident = {p["nom"]: p["id"] for p in acces["passkeys"]}
            assert (await moi.dire("passkey/oublier", id=ident["Doc"]))[0] == 200
            assert (await doc.lire("arrets"))[0] == 401
            assert (await moi.dire("passkey/oublier", id=ident["Célian"]))[0] == 409
    lancer(f)


async def recues(b, tel, **connues):
    r = await b.poster(tel, "/v1/donnees", connues=connues)
    return await r.json()


def test_regles_publiees_puis_annulees(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            tel, _ = await b.inscrire()
            n = Entree(b)
            await n.inscrire()
            avant, numero = dict(b.s.tables), b.s.patch["numero"]
            s, r = await n.dire("regle", regle=ORLY)
            assert s == 200 and r["regles"][0]["etat"] == "nouvelle"
            assert b.s.tables == avant                      # un brouillon ne part pas
            s, r = await n.dire("publier")
            assert s == 200 and r["regles"][0]["etat"] == "en ligne" and b.s.patch["numero"] == numero + 1
            tables = (await recues(b, tel))["tables"]
            posees = [e for e in json.loads(tables["StopCorrections"]) if e["name"] == "Porte d'Orléans" and e["provider_id"] == 236]
            assert [(e["line_id"], e["location_id"], e["fonde_sur"]) for e in posees] == [(197, 245, "validation observée")]
            # Les autres tables n'ont pas bougé d'un octet.
            assert {t for t in avant if b.s.tables[t] != avant[t]} == {"StopCorrections"}
            assert (await n.dire("publier"))[0] == 409
            s, r = await n.dire("annuler")
            assert s == 200 and r["regles"][0]["etat"] == "nouvelle" and b.s.tables == avant
            assert (await n.dire("annuler"))[0] == 409
    lancer(f)


def test_regles_gardees_au_redemarrage(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            n = Entree(b)
            await n.inscrire()
            await n.dire("regle", regle=ORLY)
            await n.dire("publier")
            config, patch, tables = b.config, b.s.patch, b.s.tables
        b = Banc(tmp_path)
        b.config = config
        async with b:
            assert b.s.patch == patch and b.s.tables == tables
    lancer(f)


def test_regles_sans_effet_refusees(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            n = Entree(b)
            await n.inscrire()
            essai = lambda **r: n.dire("regle", regle={"foi": "déduit", "raison": "", "mode": "Métro"} | r, essai=True)
            # Orly : déjà livrée ; la ligne 12 de la RATP peut changer, Orlyval est écrit dans l'app.
            assert (await essai(genre="ligne", exploitant=9, course=12, ligne="C01384"))[0] == 200
            assert (await essai(genre="ligne", exploitant=9, course=29, ligne="C01384"))[0] == 422
            assert (await essai(genre="ligne", exploitant=9, course=12, ligne="C99999"))[0] == 422
            # 592 est livré à part ; 528, Saint-Michel, est dans la table officielle.
            s, r = await essai(genre="arret", exploitant=3, code=528, nom="Châtelet")
            assert s == 422 and "Saint-Michel" in r["message"]
            assert (await essai(genre="arret", exploitant=3, code=592, nom="Cluny"))[0] == 200
            for faux in ({"exploitant": 0}, {"code": 70000}, {"code": "12"}, {"nom": "x"}, {"mode": "Avion"},
                         {"foi": "?"}, {"lat": 12, "lon": 2}, {"course": True}):
                s, _ = await n.dire("regle", regle=ORLY | faux)
                assert s == 422, faux
            assert (await n.lire("regles"))[1]["regles"] == []
    lancer(f)


def test_le_lecteur_lit_comme_l_app():
    cat = catalogue.ouvrir()
    l = regles.Lecteur({n: (TABLES / f"{n}.json").read_text() for n in regles.TABLES.values()}, cat)
    nom = lambda e, c, code, m: (l.arret(e, c, code, m) or ("?",))[0]
    # Relevés avec le code Swift de l'app, sur une vraie carte.
    assert nom(12, 12, 13552, "Métro") == "Aéroport d'Orly" and l.lignes(12, 12, "Métro") == ["C01384"]
    assert nom(7, 10, 31, "Tramway") == "Petit-Châtenay"
    assert nom(3, 16, 33186, "Tramway") == "Vélizy 2" and nom(3, 13, 33490, "Tramway") == "Cité Universitaire"
    assert nom(3, 17, 32804, "Tramway") == "Villejuif - Louis Aragon" and nom(3, 17, 30, "Tramway") == "Chevilly-Larue"
    assert nom(3, 18, 9282, "Train") == "La Croix de Berny" and l.lignes(3, 18, "Train") == ["C01743"]
    assert nom(19, None, 15409, "Train") == "Pont Cardinet" and nom(17, None, 26196, "Train") == "Le Bourget"
    assert nom(3, 17, 81, "Tramway") == "?" and nom(236, 197, 245, "Bus urbain") == "?"


def test_moderer(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            n = Entree(b)
            await n.inscrire()
            tels = [(await b.inscrire(IPhone()))[0] for _ in range(2)]
            await b.envoyer(tels[0], tels[0].arret("Mairie de Massy", code=900))
            await b.envoyer(tels[1], tels[1].arret("Place de France", code=900))
            s, c = await n.lire("conflits")
            assert s == 200 and len(c["votes"]) == 1
            cle = c["votes"][0]["cle"]
            assert {x["nom"] for x in c["votes"][0]["candidats"]} == {"Mairie de Massy", "Place de France"}
            s, r = await n.dire("trancher", cle=cle, nom="Mairie de Massy")
            assert s == 200 and r["arrets"][0]["etat"] == "tranche"
            assert (await n.lire("conflits"))[1]["votes"] == []
            assert (await b.publies())[0]["nom"] == "Mairie de Massy"
            await n.dire("rouvrir", cle=cle)
            s, r = await n.dire("supprimer", cle=cle, nom="Place de France")
            assert [x["nom"] for x in r["arrets"][0]["candidats"]] == ["Mairie de Massy"]
            assert (await n.dire("trancher", cle="rien", nom="Un nom"))[0] == 404
    lancer(f)


def test_avancement(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            n = Entree(b)
            await n.inscrire()
            s, c = await n.lire("couverture")
            lignes, dsp = {l[0]: l[1:] for l in c["lignes"]}, {e[0]: e for e in c["exploitants"]}
            assert lignes["C01374"][0] == sum(lignes["C01374"][1:])          # la 4, complète
            assert lignes["C01679"][0] - sum(lignes["C01679"][1:]) == 7      # le T3b, de Thérèse Pierre à Porte Dauphine
            avant = sum(dsp[236][4:7])
            s, l = await n.lire("ligne/C01374")
            assert s == 200 and all(a["foi"] for a in l["arrets"])
            assert (await n.lire("ligne/rien"))[0] == 404
            # Une règle publiée fait avancer sa délégation.
            course, ligne = b.s.cat.execute("SELECT course, ligne FROM courses WHERE exploitant = 236 AND ligne IN "
                                            "(SELECT ligne FROM arrets) ORDER BY course LIMIT 1").fetchone()
            nom = b.s.cat.execute("SELECT nom FROM arrets WHERE ligne = ?", (ligne,)).fetchone()[0]
            assert (await n.dire("regle", regle=ORLY | {"course": course, "nom": nom}))[0] == 200
            await n.dire("publier")
            dsp = {e[0]: e for e in (await n.lire("couverture"))[1]["exploitants"]}
            assert sum(dsp[236][4:7]) == avant + 1
    lancer(f)


def test_orlyval_et_funiculaire_complets():
    """Orlyval ne se valide qu'à Antony ; les deux gares du funiculaire partagent leur code."""
    cat = catalogue.ouvrir()
    couverts = lambda ident: {(n, c) for n, c in cat.execute(
        "SELECT a.nom, c.code FROM arrets a LEFT JOIN couverture c ON c.ligne = a.ligne AND c.rang = a.rang WHERE a.ligne = ?", (ident,))}
    assert couverts("C01388") == {("Antony", 9393), ("Antony", 14929)}
    assert couverts("C01385") == {("Funiculaire Gare basse", 15904), ("Funiculaire Gare haute", 15904)}


def test_une_cle_par_personne(tmp_path):
    """Deux personnes peuvent être invitées ensemble ; une nouvelle clé ne remplace que la sienne."""
    base = Base(tmp_path / "b.db", os.urandom(32), bytes(PrivateKey.generate().public_key))
    ancienne, doc, neuve = base.nouvelle_cle("Célian"), base.nouvelle_cle("Doc"), base.nouvelle_cle("Célian")
    assert [base.cle_pour(c) for c in (ancienne, doc, neuve)] == [None, "Doc", "Célian"]
    assert base.consommer_cle(neuve) and not base.consommer_cle(neuve)
    assert base.cle_attendue() and base.cle_pour(doc) == "Doc"


def test_reporter_dans_l_app(tmp_path):
    """Exportées puis reportées, les règles donnent à l'app ce que le serveur lui envoyait."""
    data, export = tmp_path / "Data", tmp_path / "regles.json"
    data.mkdir()
    textes = {n: (TABLES / f"{n}.json").read_text() for n in regles.TABLES.values()}
    for n, t in textes.items():
        (data / f"{n}.json").write_text(t)
    liste = [(ORLY, "2026-12-25"), ({"genre": "ligne", "exploitant": 9, "mode": "Métro", "course": 12, "ligne": "C01384",
                                     "foi": "déduit", "raison": ""}, "2026-12-25"),
             ({"genre": "exploitant", "exploitant": 9, "nom": "Keolis Orly"}, "2026-12-25")]
    export.write_text(json.dumps({"regles": liste}))
    reporter_regles.main(str(export), str(data))
    cat = catalogue.ouvrir()
    envoyees = regles.tables_reglees(textes, liste, cat)
    reportees = {n: (data / f"{n}.json").read_text() for n in textes}
    assert set(envoyees) == set(textes)
    for n in textes:
        assert json.loads(reportees[n]) == json.loads(envoyees[n])
        assert reportees[n].count("\n") >= textes[n].count("\n")      # la mise en forme est gardée
    # Une fois livrées, elles ne changent plus rien.
    assert regles.tables_reglees(reportees, liste, cat) == {}


def test_pages(tmp_path):
    async def f():
        async with Banc(tmp_path) as b:
            for chemin in ("/admin", "/admin/panneau.js", "/admin/panneau.css"):
                r = await b.c.get(chemin)
                assert r.status == 200 and "script-src 'self'" in r.headers["Content-Security-Policy"]
                assert "unsafe" not in r.headers["Content-Security-Policy"] and r.headers["X-Robots-Tag"]
            r = await b.c.get("/admin/logos/metro-14.svg")
            assert r.status == 200 and r.content_type == "image/svg+xml" and "sandbox" in r.headers["Content-Security-Policy"]
            assert (await b.c.get("/admin/logos/..%2Findex.html")).status == 404
    lancer(f)
