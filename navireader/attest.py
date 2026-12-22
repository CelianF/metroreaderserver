"""App Attest : prouver qu'un envoi vient d'une vraie copie de l'app.

Suit pas à pas la procédure d'Apple :
https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
Seule la racine App Attest d'Apple est de confiance, pas les autorités du système.
"""

import datetime as dt
import hmac
from hashlib import sha256
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

RACINE_APPLE = Path(__file__).with_name("racine_apple.pem").read_bytes()
OID_NONCE = x509.ObjectIdentifier("1.2.840.113635.100.8.2")
PROD = b"appattest" + bytes(7)
DEV = b"appattestdevelop"


class AttestationRefusee(Exception):
    pass


def _exiger(condition: bool, raison: str) -> None:
    if not condition:
        raise AttestationRefusee(raison)


def _valide(cert: x509.Certificate, maintenant: dt.datetime) -> bool:
    return cert.not_valid_before_utc <= maintenant <= cert.not_valid_after_utc


def verifier_attestation(brut: bytes, defi: bytes, cle_id: bytes, app_id: str, *,
                         dev: bool = False, racine: bytes = RACINE_APPLE,
                         maintenant: dt.datetime | None = None) -> bytes:
    """Rend la clé publique de l'appareil (point non compressé), ou lève AttestationRefusee."""
    maintenant = maintenant or dt.datetime.now(dt.UTC)
    try:
        objet = cbor2.loads(brut)
        _exiger(objet["fmt"] == "apple-appattest", "format")
        auth = objet["authData"]
        chaine = [x509.load_der_x509_certificate(c) for c in objet["attStmt"]["x5c"]]
        _exiger(len(chaine) == 2, "chaîne")
        feuille, intermediaire = chaine
        ca = x509.load_pem_x509_certificate(racine)

        for cert in (feuille, intermediaire, ca):
            _exiger(_valide(cert, maintenant), "certificat expiré")
        for emetteur in (intermediaire, ca):
            contraintes = emetteur.extensions.get_extension_for_class(x509.BasicConstraints).value
            _exiger(contraintes.ca, "émetteur sans droit de signer")
        intermediaire.verify_directly_issued_by(ca)
        feuille.verify_directly_issued_by(intermediaire)

        # Le nonce : SEQUENCE { [1] { OCTET STRING(32) } }, en DER, 38 octets.
        nonce = sha256(auth + sha256(defi).digest()).digest()
        der = feuille.extensions.get_extension_for_oid(OID_NONCE).value.value
        _exiger(len(der) == 38 and der[:6] == bytes.fromhex("3024a1220420"), "extension")
        _exiger(hmac.compare_digest(der[6:], nonce), "nonce")

        cle = feuille.public_key()
        _exiger(isinstance(cle, ec.EllipticCurvePublicKey) and isinstance(cle.curve, ec.SECP256R1), "clé")
        point = cle.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        _exiger(hmac.compare_digest(sha256(point).digest(), cle_id), "identifiant de clé")

        _exiger(len(auth) >= 87, "authData")
        _exiger(auth[:32] == sha256(app_id.encode()).digest(), "app")
        _exiger(auth[33:37] == bytes(4), "compteur")
        _exiger(auth[37:53] == PROD or (dev and auth[37:53] == DEV), "environnement")
        _exiger(auth[53:55] == b"\x00\x20" and auth[55:87] == cle_id, "credentialId")
        return point
    except AttestationRefusee:
        raise
    except Exception as e:  # entrée hostile : tout ce qui casse est un refus
        raise AttestationRefusee(type(e).__name__) from e


def verifier_assertion(brut: bytes, corps: bytes, point: bytes, app_id: str, compteur: int) -> int:
    """Vérifie la signature d'un envoi et rend le nouveau compteur, strictement croissant."""
    try:
        objet = cbor2.loads(brut)
        auth, signature = objet["authenticatorData"], objet["signature"]
        _exiger(len(auth) >= 37 and auth[:32] == sha256(app_id.encode()).digest(), "app")
        cle = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        nonce = sha256(auth + sha256(corps).digest()).digest()
        cle.verify(signature, nonce, ec.ECDSA(hashes.SHA256()))
        nouveau = int.from_bytes(auth[33:37], "big")
        _exiger(nouveau > compteur, "rejeu")
        return nouveau
    except AttestationRefusee:
        raise
    except InvalidSignature as e:
        raise AttestationRefusee("signature") from e
    except Exception as e:
        raise AttestationRefusee(type(e).__name__) from e
