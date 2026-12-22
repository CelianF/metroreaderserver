#!/usr/bin/env python3
"""Retrouver et bannir un spammeur, sur TON ordinateur, jamais sur le serveur.

Le serveur scelle l'auteur de chaque voix avec une clé publique ; seule la clé privée,
gardée ici, le rouvre. C'est ce qui empêche le serveur de relier les arrêts d'un appareil.

    pip install pynacl
    python3 outils/moderation.py cles          crée ~/.navireader/moderation.key
    python3 outils/moderation.py bannir CLE NOM

`bannir` lit l'export sur l'entrée et écrit les ordres sur la sortie :

    ssh VPS sudo docker exec navireader python -m navireader.admin exporter \\
      | python3 outils/moderation.py bannir '236|Bus urbain|C01234|12' 'Nom bidon' \\
      | ssh VPS sudo docker exec -i navireader python -m navireader.admin appliquer
"""

import base64
import json
import os
import sys
from pathlib import Path

from nacl.public import PrivateKey, SealedBox

FICHIER = Path(os.environ.get("NAVIREADER_CLE", "~/.navireader/moderation.key")).expanduser()


def cles() -> str:
    if not FICHIER.exists():
        FICHIER.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with os.fdopen(os.open(FICHIER, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(bytes(PrivateKey.generate()).hex())
    return bytes(PrivateKey(bytes.fromhex(FICHIER.read_text())).public_key).hex()


def bannir(cle: str, nom: str, export: list[dict], privee: bytes) -> dict:
    boite = SealedBox(PrivateKey(privee))
    auteur = {(v["cle"], v["tag"]): boite.decrypt(base64.b64decode(v["scelle"])) for v in export}
    coupables = {auteur[v["cle"], v["tag"]] for v in export if (v["cle"], v["nom"]) == (cle, nom)}
    return {"bannir": sorted(c.hex() for c in coupables),
            "supprimer": sorted([c, t] for (c, t), a in auteur.items() if a in coupables)}


if __name__ == "__main__":
    # Pas de `match` : le Python livré avec macOS est un 3.9.
    args = sys.argv[1:]
    if args == ["cles"]:
        print(cles())
    elif len(args) == 3 and args[0] == "bannir":
        ordres = bannir(args[1], args[2], [json.loads(l) for l in sys.stdin if l.strip()],
                        bytes.fromhex(FICHIER.read_text()))
        print(f"{len(ordres['bannir'])} appareil(s), {len(ordres['supprimer'])} voix", file=sys.stderr)
        print(json.dumps(ordres))
    else:
        sys.exit(__doc__)
