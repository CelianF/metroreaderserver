#!/usr/bin/env bash
# Déploie sur le VPS, depuis un ordinateur qui y a accès en SSH avec sudo.
#   VPS=utilisateur@machine deploiement/deployer.sh
# Au premier passage, crée les secrets : ceux du serveur restent sur le serveur, et la clé
# privée de modération reste sur cet ordinateur. Ne touche ni à TeaBot ni aux autres sites.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${VPS:?VPS=utilisateur@machine deploiement/deployer.sh}"
[[ -z "$(git status --porcelain)" ]] || { echo "Dépôt non propre : on ne déploie que du code publié." >&2; exit 1; }
D=/opt/navireader
# -n : une commande distante ne doit pas avaler l'entrée du script.
distant() { ssh -n "$VPS" "$1"; }
# Même règle que navireader/config.py : sinon le serveur refuserait de démarrer.
webhook_valable() { [[ -z "$1" || "$1" =~ ^https://((canary|ptb)\.)?discord\.com/api/webhooks/.+$ ]]; }

echo "== Espace et mémoire"
distant 'set -e; df -h / | tail -1; free -m | sed -n 2p
  [ "$(df --output=avail -m / | tail -1)" -gt 3000 ] || { echo "Moins de 3 Go libres : arrêt." >&2; exit 1; }
  [ "$(free -m | sed -n 2p | tr -s " " | cut -d" " -f7)" -gt 700 ] || { echo "Moins de 700 Mo de mémoire libre : arrêt." >&2; exit 1; }
  sudo -n docker inspect teabot-caddy >/dev/null'

if distant "sudo -n test -s $D/.env"; then
  echo "== Secrets déjà en place"
else
  echo "== Premier déploiement : secrets"
  [[ -x .venv/bin/python ]] || python3 -m venv .venv
  .venv/bin/python -c "import nacl" 2>/dev/null || .venv/bin/pip install -q pynacl
  PUBLIQUE=$(.venv/bin/python outils/moderation.py cles)
  if [[ -z "${WEBHOOK+x}" ]]; then
    read -rsp "Colle le webhook Discord puis Entrée (rien ne s'affiche, vide pour aucun) : " WEBHOOK; echo
  fi
  webhook_valable "$WEBHOOK" || { echo "Ce n'est pas un webhook Discord : rien n'a été enregistré, relance le script." >&2; exit 1; }
  # Le 600 est posé avant d'écrire : umask ne vaut rien si /opt a une ACL par défaut.
  # Par l'entrée standard : rien dans la liste des processus ni dans l'historique du shell.
  printf 'CLE_MODERATION_PUBLIQUE=%s\nDISCORD_WEBHOOK=%s\nDIGEST_MINUTES=60\n' "$PUBLIQUE" "$WEBHOOK" |
    ssh "$VPS" "sudo -n sh -c 'set -e; mkdir -p $D; chmod 755 $D; rm -f $D/.env.neuf; install -m 600 /dev/null $D/.env.neuf; { cat; echo CLE_BASE=\$(openssl rand -hex 32); echo CLE_DEFIS=\$(openssl rand -hex 32); } > $D/.env.neuf; mv $D/.env.neuf $D/.env'"
fi

echo "== Code $(git rev-parse --short HEAD) (la première construction prend quelques minutes)"
git archive HEAD | ssh "$VPS" "set -e; sudo -n rm -rf $D/source.neuf; sudo -n mkdir -p $D/source.neuf; sudo -n tar x -C $D/source.neuf
  sudo -n ln -sf $D/.env $D/source.neuf/.env; sudo -n rm -rf $D/source; sudo -n mv $D/source.neuf $D/source"
distant "set -e; if sudo -n docker image inspect navireader:courant >/dev/null 2>&1; then sudo -n docker tag navireader:courant navireader:precedent; fi
  sudo -n docker build -q -t navireader:courant $D/source
  sudo -n docker compose -p navireader --project-directory $D/source up -d --no-build --wait" || {
  echo "La construction ou le démarrage a échoué. Journaux du conteneur :" >&2
  distant "sudo -n docker logs --tail 30 navireader 2>&1" | sed -E 's#https?://[^ ]+#[adresse]#g; s/[0-9a-fA-F]{32,}/[hexa]/g' >&2 || true
  exit 1
}

echo "== Page de confidentialité"
distant "set -e; W=/opt/sites/www/navireader; sudo -n mkdir -p \$W/confidentialite; sudo -n chmod 755 \$W \$W/confidentialite
  sudo -n install -m 644 $D/source/site/confidentialite/index.html \$W/confidentialite/index.html"

echo "== Caddy"
# Un extrait cassé couperait aussi teabot.fr au prochain redémarrage : on le retire s'il ne valide pas.
distant "set -e; F=/opt/sites/caddy/navireader.caddy; A=$D/navireader.caddy.avant
  C='sudo -n docker exec teabot-caddy caddy'; O='--config /etc/caddy/Caddyfile --adapter caddyfile'
  if ! sudo -n cmp -s $D/source/deploiement/navireader.caddy \$F; then
    sudo -n rm -f \$A; if sudo -n test -f \$F; then sudo -n cp \$F \$A; fi
    sudo -n install -m 644 $D/source/deploiement/navireader.caddy \$F
    if ! \$C validate \$O >/dev/null 2>&1; then
      sudo -n rm \$F; if sudo -n test -f \$A; then sudo -n mv \$A \$F; fi
      echo 'Extrait Caddy refusé, retiré.' >&2; exit 1
    fi
    \$C reload \$O
  fi"

echo "== Vérification"
curl -fsS --retry 12 --retry-delay 5 --retry-all-errors https://navireader.transiplan.fr/v1/sante; echo
if distant "sudo -n grep -q '^DISCORD_WEBHOOK=.' $D/.env"; then
  distant "sudo -n docker exec navireader python -m navireader.admin essai" || echo "Le serveur marche, mais Discord n'a pas répondu : vérifie le webhook dans $D/.env." >&2
fi
echo "En ligne : https://navireader.transiplan.fr/v1/sante"
echo "Retour arrière : ssh $VPS 'sudo docker tag navireader:precedent navireader:courant && sudo docker compose -p navireader --project-directory $D/source up -d --no-build'"
