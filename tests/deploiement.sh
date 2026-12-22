#!/usr/bin/env bash
# Joue deployer.sh et mise-a-jour.sh en entier sur une machine jetable (la CI) : un vrai Caddy,
# un vrai conteneur, et un « ssh » qui exécute sur place. Ne pas lancer ailleurs : écrit dans /opt.
set -euxo pipefail
[[ "${CI:-}" == true ]] || { echo "Réservé à la CI." >&2; exit 1; }
B=$(mktemp -d)
cat > "$B/ssh" <<'S'
#!/bin/bash
[[ "$1" == -n ]] && { shift; exec </dev/null; }
shift; exec bash -c "$*"
S
printf '#!/bin/sh\necho "curl simulé"\n' > "$B/curl"
chmod +x "$B"/*
sudo mkdir -p /opt/sites/caddy
# local_certs : la CI ne doit pas demander de certificat pour le vrai domaine.
printf '{\n\tlocal_certs\n\tskip_install_trust\n}\nimport /etc/caddy/sites/*.caddy\n' > "$B/Caddyfile"
docker network create teabot_default
docker run -d --name teabot-caddy --network teabot_default -p 127.0.0.1:8443:443 -v "$B/Caddyfile:/etc/caddy/Caddyfile:ro" \
  -v /opt/sites/caddy:/etc/caddy/sites:ro caddy:2-alpine
export NAVIREADER_CLE="$B/moderation.key" VPS=test@ici

PATH="$B:$PATH" WEBHOOK="" deploiement/deployer.sh
[[ "$(sudo stat -c %a /opt/navireader/.env)" == 600 ]]
par_caddy() {
  curl -fsSk --retry 6 --retry-delay 2 --retry-all-errors --max-time 10 \
    --resolve navireader.transiplan.fr:8443:127.0.0.1 "https://navireader.transiplan.fr:8443$1"
}
par_caddy /v1/sante | grep '"ok": *true'
par_caddy /v1/arrets.json | grep ODbL
AVANT=$(sudo md5sum /opt/navireader/.env)
PATH="$B:$PATH" deploiement/deployer.sh          # un second passage garde les secrets
[[ "$(sudo md5sum /opt/navireader/.env)" == "$AVANT" ]]

for refus in "" id "deploy" "deploy abc; id" "deploy $GITHUB_SHA x" "deploy ../../etc"; do
  if SSH_ORIGINAL_COMMAND="$refus" deploiement/mise-a-jour.sh 2>/dev/null; then echo "aurait dû refuser : $refus"; exit 1; fi
done
SSH_ORIGINAL_COMMAND="deploy $GITHUB_SHA" deploiement/mise-a-jour.sh
SSH_ORIGINAL_COMMAND=rollback deploiement/mise-a-jour.sh
par_caddy /v1/sante | grep '"ok": *true'

# Un extrait refusé par Caddy est retiré, et le précédent revient.
sudo cp /opt/sites/caddy/navireader.caddy "$B/bon"
echo "nimporte_quoi {" >> deploiement/navireader.caddy
git -c user.name=ci -c user.email=ci@localhost commit -qam essai
if PATH="$B:$PATH" deploiement/deployer.sh; then echo "aurait dû échouer"; exit 1; fi
sudo cmp /opt/sites/caddy/navireader.caddy "$B/bon"
docker stats --no-stream navireader
echo "TOUT EST BON"
