"""Les passkeys du panneau (WebAuthn), au strict nécessaire : clés P-256, sans attestation.

https://www.w3.org/TR/webauthn-3/#sctn-rp-operations
"""

import base64
import hmac
import io
import json
from hashlib import sha256

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PRESENT, VERIFIE, CLE_JOINTE = 0x01, 0x04, 0x40


class PasskeyRefusee(Exception):
    pass


def _exiger(condition: bool, raison: str) -> None:
    if not condition:
        raise PasskeyRefusee(raison)


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def de_b64url(t, maxi: int = 16384) -> bytes:
    _exiger(isinstance(t, str) and len(t) <= maxi, "base64")
    try:
        return base64.b64decode(t + "=" * (-len(t) % 4), altchars=b"-_", validate=True)
    except ValueError as e:
        raise PasskeyRefusee("base64") from e


def defi_annonce(reponse) -> str:
    """Le défi que le navigateur dit avoir signé ; `_client` vérifie ensuite que c'est bien lui."""
    try:
        return str(json.loads(de_b64url(reponse["clientDataJSON"]))["challenge"])
    except (KeyError, TypeError, ValueError, RecursionError) as e:
        raise PasskeyRefusee("clientData") from e


def _client(brut: bytes, sorte: str, defi: str, origine: str) -> None:
    d = json.loads(brut)
    _exiger(d["type"] == sorte, "type")
    _exiger(hmac.compare_digest(d["challenge"].encode(), defi.encode()), "défi")
    _exiger(d["origin"] == origine, "origine")
    _exiger(not d.get("crossOrigin"), "cadre")


def _auth(auth: bytes, domaine: str) -> int:
    _exiger(len(auth) >= 37 and hmac.compare_digest(auth[:32], sha256(domaine.encode()).digest()), "domaine")
    # Présence et vérification : Face ID, Touch ID ou le code de l'appareil.
    _exiger(auth[32] & PRESENT and auth[32] & VERIFIE, "vérification")
    return int.from_bytes(auth[33:37], "big")


def verifier_creation(reponse: dict, defi: str, origine: str, domaine: str) -> tuple[bytes, bytes, int]:
    """Rend l'identifiant de la passkey, sa clé publique et son compteur."""
    try:
        _client(de_b64url(reponse["clientDataJSON"]), "webauthn.create", defi, origine)
        auth = cbor2.loads(de_b64url(reponse["attestationObject"]))["authData"]
        compteur = _auth(auth, domaine)
        _exiger(auth[32] & CLE_JOINTE, "clé absente")
        n = int.from_bytes(auth[53:55], "big")
        _exiger(1 <= n <= 1023 and len(auth) > 55 + n, "identifiant")
        cose = cbor2.CBORDecoder(io.BytesIO(auth[55 + n:])).decode()
        _exiger((cose[1], cose[3], cose[-1]) == (2, -7, 1), "algorithme")
        x, y = cose[-2], cose[-3]
        _exiger(len(x) == len(y) == 32, "clé")
        cle = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + x + y)
        return auth[55:55 + n], cle.public_bytes(serialization.Encoding.X962,
                                                 serialization.PublicFormat.UncompressedPoint), compteur
    except PasskeyRefusee:
        raise
    except Exception as e:  # entrée hostile : tout ce qui casse est un refus
        raise PasskeyRefusee(type(e).__name__) from e


def verifier_connexion(reponse: dict, defi: str, origine: str, domaine: str, point: bytes, compteur: int) -> int:
    """Rend le nouveau compteur. Les passkeys synchronisées le laissent à zéro."""
    try:
        client, auth = de_b64url(reponse["clientDataJSON"]), de_b64url(reponse["authenticatorData"])
        _client(client, "webauthn.get", defi, origine)
        nouveau = _auth(auth, domaine)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point).verify(
            de_b64url(reponse["signature"]), auth + sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        _exiger(nouveau > compteur or nouveau == compteur == 0, "rejeu")
        return nouveau
    except PasskeyRefusee:
        raise
    except Exception as e:
        raise PasskeyRefusee(type(e).__name__) from e
