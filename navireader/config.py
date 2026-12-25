"""Les réglages, tous lus dans l'environnement. Aucun secret n'a de valeur par défaut."""

import os
import re
from dataclasses import dataclass, field


# L'adresse copiée depuis Discord Canary ou PTB garde leur sous-domaine. Même règle dans deployer.sh.
WEBHOOK = re.compile(r"https://((canary|ptb)\.)?discord\.com/api/webhooks/.+")


class ConfigInvalide(SystemExit):
    pass


def _hexa(nom: str, env, octets: int = 32) -> bytes:
    brut = env.get(nom, "")
    if not re.fullmatch(rf"[0-9a-fA-F]{{{octets * 2}}}", brut):
        # Jamais la valeur dans le message : il finit dans les journaux.
        raise ConfigInvalide(f"{nom} doit faire {octets * 2} caractères hexadécimaux")
    return bytes.fromhex(brut)


@dataclass(frozen=True)
class Config:
    cle_base: bytes = field(repr=False)
    cle_defis: bytes = field(repr=False)
    cle_moderation: bytes            # publique : la privée n'est jamais sur le serveur
    webhook: str = field(default="", repr=False)
    webhook_problemes: str = field(default="", repr=False)   # à défaut, le même salon
    dossier: str = "/data"
    app_id: str = "3H92LK9UXU.com.celianf.metroreaderapp"
    attest_dev: bool = False
    port: int = 8080
    # L'adresse du panneau : une passkey ne vaut que pour elle.
    origine: str = "https://navireader.transiplan.fr"
    base_max_mo: int = 500
    digest_minutes: int = 60
    # Quotas
    arrets_par_jour: int = 100
    requetes_appareil_minute: int = 10
    requetes_ip_minute: int = 60
    inscriptions_ip_heure: int = 30   # les opérateurs mobiles partagent une IP entre abonnés
    ecritures_par_jour: int = 5000
    problemes_par_jour: int = 5
    problemes_total_jour: int = 100
    # DeviceCheck, facultatif : un bannissement survit alors à la réinstallation
    dc_equipe: str = ""
    dc_cle_id: str = ""
    dc_cle_fichier: str = ""

    @staticmethod
    def lire(env=os.environ) -> "Config":
        entier = lambda nom, defaut: int(env.get(nom) or defaut)
        webhooks = []
        for nom in ("DISCORD_WEBHOOK", "DISCORD_WEBHOOK_PROBLEMES"):
            webhooks.append(env.get(nom, ""))
            if webhooks[-1] and not WEBHOOK.fullmatch(webhooks[-1]):
                raise ConfigInvalide(f"{nom} n'est pas un webhook Discord")
        return Config(
            cle_base=_hexa("CLE_BASE", env),
            cle_defis=_hexa("CLE_DEFIS", env),
            cle_moderation=_hexa("CLE_MODERATION_PUBLIQUE", env),
            webhook=webhooks[0],
            webhook_problemes=webhooks[1],
            dossier=env.get("DOSSIER", "/data"),
            app_id=env.get("APP_ID") or Config.app_id,
            attest_dev=env.get("ATTEST_DEV") == "1",
            port=entier("PORT", 8080),
            origine=env.get("ORIGINE") or Config.origine,
            base_max_mo=entier("BASE_MAX_MO", 500),
            digest_minutes=entier("DIGEST_MINUTES", 60),
            arrets_par_jour=entier("ARRETS_PAR_JOUR", 100),
            ecritures_par_jour=entier("ECRITURES_PAR_JOUR", 5000),
            dc_equipe=env.get("DC_EQUIPE", ""),
            dc_cle_id=env.get("DC_CLE_ID", ""),
            dc_cle_fichier=env.get("DC_CLE_FICHIER", ""),
        )
