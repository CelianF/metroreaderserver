"""DeviceCheck : un bit « banni » par appareil, tenu par Apple, qui survit à la réinstallation.

Facultatif. Sans clé DeviceCheck, un bannissement ne vaut que pour l'installation.
Apple ne dit rien d'autre de l'appareil, et le jeton n'est ni gardé ni journalisé.
"""

import base64
import json
import logging
import time
import uuid

import aiohttp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

journal = logging.getLogger("navireader.devicecheck")
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")


class DeviceCheck:
    def __init__(self, equipe: str, cle_id: str, fichier: str, session: aiohttp.ClientSession, dev: bool = False):
        self.actif = bool(equipe and cle_id and fichier)
        self._equipe, self._cle_id, self._session = equipe, cle_id, session
        self._url = f"https://api{'.development' if dev else ''}.devicecheck.apple.com/v1/"
        if self.actif:
            with open(fichier, "rb") as f:
                self._cle = serialization.load_pem_private_key(f.read(), None)

    def _jwt(self) -> str:
        tete = b64(json.dumps({"alg": "ES256", "kid": self._cle_id}).encode())
        corps = b64(json.dumps({"iss": self._equipe, "iat": int(time.time())}).encode())
        r, s = decode_dss_signature(self._cle.sign(tete + b"." + corps, ec.ECDSA(hashes.SHA256())))
        return (tete + b"." + corps + b"." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))).decode()

    async def _appeler(self, route: str, jeton: str, **plus) -> dict | None:
        corps = {"device_token": jeton, "transaction_id": str(uuid.uuid4()),
                 "timestamp": int(time.time() * 1000), **plus}
        try:
            async with self._session.post(self._url + route, json=corps,
                                          headers={"Authorization": f"Bearer {self._jwt()}"},
                                          timeout=aiohttp.ClientTimeout(total=8)) as r:
                texte = await r.text()
                if r.status != 200:
                    journal.warning("DeviceCheck %s a répondu %s", route, r.status)
                    return None
        except Exception as e:
            journal.warning("DeviceCheck injoignable : %s", type(e).__name__)
            return None
        try:
            return json.loads(texte)
        except ValueError:
            return {}  # « Failed to find bit state » : appareil jamais marqué

    async def banni(self, jeton: str | None) -> bool:
        """Une panne d'Apple laisse passer : App Attest et les quotas tiennent toujours."""
        if not self.actif or not jeton:
            return False
        return bool((await self._appeler("query_two_bits", jeton) or {}).get("bit0"))

    async def bannir(self, jeton: str | None) -> None:
        if self.actif and jeton:
            await self._appeler("update_two_bits", jeton, bit0=True, bit1=False)
