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

echo "== Espace et mémoire"
ssh "$VPS" 'df -h / | tail -1; free -m | sed -n 2p
  [ "$(df --output=avail -m / | tail -1)" -gt 3000 ] || { echo "Moins de 3 Go libres : on s arrete." >&2; exit 1; }'

if ! ssh "$VPS" "sudo test -s $D/.env"; then
  echo "== Premier déploiement : secrets"
  [[ -d .venv ]] || { python3 -m venv .venv; .venv/bin/pip install -q pynacl; }
  PUBLIQUE=$(.venv/bin/python outils/moderation.py cles)
  read -rsp "Webhook Discord (vide pour aucun) : " WEBHOOK; echo
  # Par l'entrée standard : rien dans la liste des processus ni dans l'historique du shell.
  printf 'CLE_MODERATION_PUBLIQUE=%s\nDISCORD_WEBHOOK=%s\nDIGEST_MINUTES=60\n' "$PUBLIQUE" "$WEBHOOK" |
    ssh "$VPS" "sudo sh -c 'umask 077; mkdir -p $D; { cat; echo CLE_BASE=\$(openssl rand -hex 32); echo CLE_DEFIS=\$(openssl rand -hex 32); } > $D/.env'"
fi

echo "== Code $(git rev-parse --short HEAD)"
git archive HEAD | ssh "$VPS" "sudo rm -rf $D/source.neuf && sudo mkdir -p $D/source.neuf && sudo tar x -C $D/source.neuf \
  && sudo ln -sf $D/.env $D/source.neuf/.env && sudo rm -rf $D/source && sudo mv $D/source.neuf $D/source"
ssh "$VPS" "sudo docker image inspect navireader:courant >/dev/null 2>&1 && sudo docker tag navireader:courant navireader:precedent; \
  cd $D/source && sudo docker compose -p navireader up -d --build --wait"

echo "== Caddy"
# Un extrait cassé couperait aussi teabot.fr au prochain redémarrage : on le retire s'il ne valide pas.
ssh "$VPS" "set -e; F=/opt/sites/caddy/navireader.caddy
  C='sudo docker exec teabot-caddy caddy'; O='--config /etc/caddy/Caddyfile --adapter caddyfile'
  if ! sudo cmp -s $D/source/deploiement/navireader.caddy \$F; then
    sudo cp \$F /tmp/navireader.caddy.avant 2>/dev/null || true
    sudo install -m 644 $D/source/deploiement/navireader.caddy \$F
    if ! \$C validate \$O; then
      sudo rm \$F; [ -f /tmp/navireader.caddy.avant ] && sudo mv /tmp/navireader.caddy.avant \$F
      echo 'Extrait Caddy refusé, retiré.' >&2; exit 1
    fi
    \$C reload \$O
  fi"

echo "== Vérification"
curl -fsS --retry 8 --retry-delay 4 --retry-all-errors https://navireader.transiplan.fr/v1/sante; echo
curl -fsS https://navireader.transiplan.fr/v1/arrets.json | head -c 200; echo
echo "Retour arrière : ssh $VPS 'sudo docker tag navireader:precedent navireader:courant && cd $D/source && sudo docker compose -p navireader up -d --no-build'"
