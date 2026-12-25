"""La base, chiffrée sur disque par SQLCipher.

Ce qu'elle ne contient pas, et c'est voulu : aucune adresse IP, aucune position, aucun
numéro de carte, aucune heure, et aucun lien lisible entre un appareil et ses arrêts.

- `voix.tag` : l'empreinte d'un secret que l'app garde pour elle. Elle dédoublonne les
  voix d'un appareil sur UN arrêt ; d'un arrêt à l'autre, elle change.
- `voix.scelle` : l'identifiant de l'appareil, scellé avec la clé publique de modération.
  La clé privée n'est pas sur le serveur : lui-même ne peut pas le rouvrir.

Les dernières tables sont celles du panneau. `journal` est daté : il ne note que ce que la
modération y fait, jamais un envoi.
"""

import datetime as dt
import os
import secrets
import shutil
import time
from hashlib import sha256
from pathlib import Path

from nacl.public import PublicKey, SealedBox
from sqlcipher3 import dbapi2 as sql

from . import conflits

NOMS_PAR_ARRET = 8

SCHEMA = """
CREATE TABLE IF NOT EXISTS appareils (
    cle_id BLOB PRIMARY KEY, id BLOB NOT NULL UNIQUE, point BLOB NOT NULL,
    compteur INTEGER NOT NULL, banni INTEGER NOT NULL DEFAULT 0, mois INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS arrets (
    cle TEXT PRIMARY KEY, exploitant INTEGER NOT NULL, mode TEXT NOT NULL,
    ligne TEXT, course INTEGER, code INTEGER NOT NULL,
    tranche TEXT, tranche_semaine INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS voix (
    cle TEXT NOT NULL, tag BLOB NOT NULL, nom TEXT NOT NULL, lat REAL, lon REAL,
    origine TEXT NOT NULL, gps INTEGER NOT NULL, poids INTEGER NOT NULL,
    scelle BLOB NOT NULL, semaine INTEGER NOT NULL,
    PRIMARY KEY (cle, tag)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS signalements (
    cle TEXT NOT NULL, nom TEXT NOT NULL, tag BLOB NOT NULL,
    PRIMARY KEY (cle, nom, tag)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS passkeys (
    id BLOB PRIMARY KEY, point BLOB NOT NULL, compteur INTEGER NOT NULL, nom TEXT NOT NULL, cree TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS cle_panneau (empreinte BLOB PRIMARY KEY, nom TEXT NOT NULL, expire INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS regles (cle TEXT PRIMARY KEY, corps TEXT NOT NULL, date TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS publications (
    id INTEGER PRIMARY KEY, date TEXT NOT NULL, regles TEXT NOT NULL, annulee INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS journal (id INTEGER PRIMARY KEY, date TEXT NOT NULL, qui TEXT NOT NULL, texte TEXT NOT NULL);
"""


def semaine() -> int:
    return int(time.time() // 604800)


def mois() -> int:
    t = time.gmtime()
    return t.tm_year * 12 + t.tm_mon


def maintenant() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


class Base:
    def __init__(self, chemin: str | Path, cle: bytes, moderation: bytes, max_mo: int = 500):
        self.chemin = Path(chemin)
        self._boite = SealedBox(PublicKey(moderation))
        self.db = sql.connect(str(chemin), isolation_level=None, timeout=10)
        self.db.execute(f"PRAGMA key = \"x'{cle.hex()}'\"")
        self.db.execute("SELECT count(*) FROM sqlite_master").fetchone()  # lève si la clé est fausse
        self.db.execute("PRAGMA secure_delete = ON")
        page = self.db.execute("PRAGMA page_size").fetchone()[0]
        self.max_octets = max_mo * 1024 * 1024
        self.db.execute(f"PRAGMA max_page_count = {self.max_octets // int(page)}")
        self.db.executescript(SCHEMA)

    # ── Appareils

    def appareil(self, cle_id: bytes):
        l = self.db.execute("SELECT id, point, compteur, banni FROM appareils WHERE cle_id = ?",
                            (cle_id,)).fetchone()
        return l and {"id": l[0], "point": l[1], "compteur": l[2], "banni": bool(l[3])}

    def inscrire(self, cle_id: bytes, point: bytes) -> None:
        # Une réinscription ne remet ni le compteur ni le bannissement à zéro.
        self.db.execute("INSERT OR IGNORE INTO appareils VALUES (?, ?, ?, 0, 0, ?)",
                        (cle_id, os.urandom(16), point, mois()))

    def avancer(self, cle_id: bytes, compteur: int) -> bool:
        return self.db.execute(
            "UPDATE appareils SET compteur = ?, mois = ? WHERE cle_id = ? AND compteur < ?",
            (compteur, mois(), cle_id, compteur)).rowcount == 1

    # ── Voix

    @staticmethod
    def tag(cle: str, tag: bytes) -> bytes:
        """Haché avec l'arrêt : même une app modifiée qui réemploie son tag ne relie rien."""
        return sha256(cle.encode() + b"\0" + tag).digest()[:16]

    def voter(self, a: dict, tag: bytes, appareil: bytes) -> str:
        """Pose ou remplace une voix. Rend « nouvelle » (nom inédit ici), « voix », « idem » ou « plein »."""
        cle, t = a["cle"], self.tag(a["cle"], tag)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            noms = dict(self.db.execute(
                "SELECT nom, SUM(poids) FROM voix WHERE cle = ? GROUP BY nom", (cle,)).fetchall())
            avant = self.db.execute("SELECT nom, poids FROM voix WHERE cle = ? AND tag = ?",
                                    (cle, t)).fetchone()
            if avant and avant == (a["nom"], a["poids"]):
                self.db.execute("COMMIT")
                return "idem"
            if a["nom"] not in noms and len(noms) >= NOMS_PAR_ARRET:
                # Un spammeur ne doit pas pouvoir fermer un arrêt en le remplissant :
                # le nom le moins soutenu cède, s'il ne vaut pas mieux que le nouveau.
                faible = min(noms, key=noms.get)
                if noms[faible] > a["poids"]:
                    self.db.execute("COMMIT")
                    return "plein"
                self.db.execute("DELETE FROM voix WHERE cle = ? AND nom = ?", (cle, faible))
            self.db.execute("INSERT OR IGNORE INTO arrets VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)",
                            (cle, a["exploitant"], a["mode"], a["ligne"], a["course"], a["code"]))
            self.db.execute("INSERT OR REPLACE INTO voix VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (cle, t, a["nom"], a["lat"], a["lon"], a["origine"], int(a["gps"]),
                             a["poids"], self._boite.encrypt(appareil), semaine()))
            self.db.execute("COMMIT")
            return "voix" if a["nom"] in noms else "nouvelle"
        except BaseException:
            if self.db.in_transaction:      # une base pleine a déjà tout annulé
                self.db.execute("ROLLBACK")
            raise

    def retirer(self, paires: list[tuple[str, bytes]]) -> int:
        """Efface les voix désignées par leur tag, que seul l'appareil connaît."""
        n = 0
        for cle, tag in paires:
            n += self.db.execute("DELETE FROM voix WHERE cle = ? AND tag = ?",
                                 (cle, self.tag(cle, tag))).rowcount
            self.db.execute("DELETE FROM signalements WHERE cle = ? AND tag = ?",
                            (cle, self.tag(cle, tag)))
        self.balayer()
        return n

    def signaler(self, cle: str, nom: str, tag: bytes) -> bool:
        if not self.db.execute("SELECT 1 FROM voix WHERE cle = ? AND nom = ? LIMIT 1",
                               (cle, nom)).fetchone():
            return False
        return self.db.execute("INSERT OR IGNORE INTO signalements VALUES (?, ?, ?)",
                               (cle, nom, self.tag(cle, tag))).rowcount == 1

    # ── Modération

    def trancher(self, cle: str, nom: str) -> bool:
        return self.db.execute("UPDATE arrets SET tranche = ?, tranche_semaine = ? WHERE cle = ?",
                               (nom, semaine(), cle)).rowcount == 1

    def rouvrir(self, cle: str) -> None:
        self.db.execute("UPDATE arrets SET tranche = NULL, tranche_semaine = NULL WHERE cle = ?", (cle,))
        self.balayer()

    def supprimer(self, cle: str, nom: str | None = None) -> int:
        n = self.db.execute("DELETE FROM voix WHERE cle = ? AND (? IS NULL OR nom = ?)", (cle, nom, nom)).rowcount
        self.db.execute("UPDATE arrets SET tranche = NULL WHERE cle = ? AND (? IS NULL OR tranche = ?)", (cle, nom, nom))
        self.balayer()
        return n

    # ── Le panneau

    def nouvelle_cle(self, nom: str, duree: int = 900) -> str:
        """Une clé à usage unique pour que cette personne enregistre sa passkey. Sa précédente ne vaut plus."""
        cle = "".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(20))
        self.db.execute("DELETE FROM cle_panneau WHERE nom = ? OR expire <= ?", (nom, int(time.time())))
        self.db.execute("INSERT INTO cle_panneau VALUES (?, ?, ?)", (self._empreinte_cle(cle), nom, int(time.time()) + duree))
        return "-".join(cle[i:i + 5] for i in range(0, 20, 5))

    @staticmethod
    def _empreinte_cle(cle: str) -> bytes:
        return sha256("".join(c for c in cle.upper() if c.isalnum()).encode()).digest()

    def cle_attendue(self) -> bool:
        return bool(self.db.execute("SELECT 1 FROM cle_panneau WHERE expire > ?", (int(time.time()),)).fetchone())

    def cle_pour(self, cle: str) -> str | None:
        """À qui cette clé a été donnée, si elle vaut encore."""
        l = self.db.execute("SELECT nom FROM cle_panneau WHERE empreinte = ? AND expire > ?",
                            (self._empreinte_cle(cle), int(time.time()))).fetchone()
        return l and l[0]

    def consommer_cle(self, cle: str) -> bool:
        return self.db.execute("DELETE FROM cle_panneau WHERE empreinte = ? AND expire > ?",
                               (self._empreinte_cle(cle), int(time.time()))).rowcount == 1

    def noter(self, qui: str, texte: str) -> None:
        self.db.execute("INSERT INTO journal (date, qui, texte) VALUES (?, ?, ?)", (maintenant(), qui, texte))
        self.db.execute("DELETE FROM journal WHERE id <= (SELECT MAX(id) FROM journal) - 300")

    # ── Lecture

    def verdicts(self, cle: str | None = None):
        """(arrêt, verdict, coordonnées par nom) pour chaque arrêt, ou pour un seul."""
        ou, args = ("WHERE v.cle = ?", (cle,)) if cle else ("", ())
        lignes = self.db.execute(f"""
            SELECT a.cle, a.exploitant, a.mode, a.ligne, a.course, a.code, a.tranche,
                   v.nom, SUM(v.poids), COUNT(*), MAX(v.lat), MAX(v.lon),
                   SUM(v.semaine > a.tranche_semaine)
            FROM voix v JOIN arrets a USING (cle) {ou}
            GROUP BY v.cle, v.nom ORDER BY v.cle""", args)
        courant, candidats, lieux, contre = None, [], {}, 0

        def finir():
            v = conflits.juger(candidats, courant[6], contre)
            return dict(zip(("cle", "exploitant", "mode", "ligne", "course", "code"), courant)), v, lieux

        for l in lignes:
            if courant is None or l[0] != courant[0]:
                if courant:
                    yield finir()
                courant, candidats, lieux, contre = l[:7], [], {}, 0
            candidats.append(conflits.Candidat(l[7], l[8], l[9]))
            lieux[l[7]] = (l[10], l[11])
            if l[6] is not None and l[7] != l[6]:
                contre += l[12] or 0
        if courant:
            yield finir()

    def version(self) -> int:
        """Change quand un autre processus — la modération — a écrit dans la base."""
        return self.db.execute("PRAGMA data_version").fetchone()[0]

    # ── Entretien

    def balayer(self) -> None:
        self.db.execute("DELETE FROM arrets WHERE tranche IS NULL AND cle NOT IN (SELECT cle FROM voix)")
        self.db.execute("DELETE FROM signalements WHERE NOT EXISTS "
                        "(SELECT 1 FROM voix v WHERE v.cle = signalements.cle AND v.nom = signalements.nom)")

    def entretenir(self) -> None:
        """Oublie les appareils muets depuis un an. Les bannis restent, sinon ils reviendraient."""
        self.db.execute("DELETE FROM appareils WHERE banni = 0 AND mois < ?", (mois() - 12,))
        self.balayer()

    def occupation(self) -> float:
        pages = self.db.execute("PRAGMA page_count").fetchone()[0]
        libres = self.db.execute("PRAGMA freelist_count").fetchone()[0]
        taille = int(self.db.execute("PRAGMA page_size").fetchone()[0])
        return (pages - libres) * taille / self.max_octets

    def sauvegarder(self, dossier: Path, garder: int = 7) -> Path:
        """Copie le fichier tel quel, donc chiffré, pendant qu'un verrou retient les écritures."""
        dossier.mkdir(parents=True, exist_ok=True)
        copie = dossier / time.strftime("navireader-%Y-%m-%d.db", time.gmtime())
        temporaire = copie.with_suffix(".tmp")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            shutil.copyfile(self.chemin, temporaire)
        finally:
            self.db.execute("ROLLBACK")
        temporaire.replace(copie)
        for vieux in sorted(dossier.glob("navireader-*.db"))[:-garder]:
            vieux.unlink()
        return copie
