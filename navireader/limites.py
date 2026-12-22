"""Les quotas, en mémoire seulement : aucune adresse IP ne touche le disque."""

import ipaddress
import time
from collections import OrderedDict


class Quota:
    """Au plus `max` unités par fenêtre glissante de `duree` secondes et par clé."""

    def __init__(self, max: int, duree: float, cles_max: int = 20_000, horloge=time.monotonic):
        self.max, self.duree, self.cles_max, self.horloge = max, duree, cles_max, horloge
        self._seaux: OrderedDict = OrderedDict()   # clé → (jetons restants, instant)

    def _niveau(self, cle) -> float:
        jetons, vu = self._seaux.get(cle, (self.max, self.horloge()))
        return min(self.max, jetons + (self.horloge() - vu) * self.max / self.duree)

    def prendre(self, cle, n: int = 1) -> bool:
        niveau = self._niveau(cle)
        accorde = niveau >= n
        self._seaux[cle] = (niveau - n if accorde else niveau, self.horloge())
        self._seaux.move_to_end(cle)
        while len(self._seaux) > self.cles_max:
            self._seaux.popitem(last=False)
        return accorde


def reseau(ip: str) -> str:
    """Une IPv6 compte pour son /64 : un abonné en a des milliards à lui seul."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "?"
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a) if a.version == 4 else str(ipaddress.ip_network(f"{a}/64", strict=False))
