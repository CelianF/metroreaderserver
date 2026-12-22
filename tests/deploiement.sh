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

# Un webhook refusé par le serveur ne doit pas être enregistré.
if PATH="$B:$PATH" WEBHOOK="https://exemple.fr/api/webhooks/1/faux" deploiement/deployer.sh; then echo "aurait dû refuser le webhook"; exit 1; fi
sudo test ! -e /opt/navireader/.env
# Celui de Discord Canary doit laisser démarrer (faux jeton : le message d'essai échoue, sans gravité).
PATH="$B:$PATH" WEBHOOK="https://canary.discord.com/api/webhooks/1/faux" deploiement/deployer.sh
[[ "$(sudo stat -c %a /opt/navireader/.env)" == 600 ]]
par_caddy() {
  curl -fsSk --retry 6 --retry-delay 2 --retry-all-errors --max-time 10 \
    --resolve navireader.transiplan.fr:8443:127.0.0.1 "https://navireader.transiplan.fr:8443$1"
}
par_caddy /v1/sante | grep '"ok": *true'
# La liste des arrêts ne se lit pas sans l'app.
for route in "GET /v1/arrets.json" "GET /v1/arrets" "POST /v1/arrets"; do
  code=$(curl -sk -X "${route% *}" -o "$B/liste" -w '%{http_code}' --max-time 10 \
    --resolve navireader.transiplan.fr:8443:127.0.0.1 "https://navireader.transiplan.fr:8443${route#* }")
  [[ "$code" == 40[0-5] ]]
  if grep arrets "$B/liste"; then exit 1; fi
done
AVANT=$(sudo md5sum /opt/navireader/.env)
PATH="$B:$PATH" deploiement/deployer.sh          # un second passage garde les secrets
[[ "$(sudo md5sum /opt/navireader/.env)" == "$AVANT" ]]

for refus in "" id "deploy" "deploy abc; id" "deploy $GITHUB_SHA x" "deploy ../../etc"; do
  if SSH_ORIGINAL_COMMAND="$refus" deploiement/mise-a-jour.sh 2>/dev/null; then echo "aurait dû refuser : $refus"; exit 1; fi
done
SSH_ORIGINAL_COMMAND="deploy $GITHUB_SHA" deploiement/mise-a-jour.sh
SSH_ORIGINAL_COMMAND=rollback deploiement/mise-a-jour.sh
par_caddy /v1/sante | grep '"ok": *true'

# Un démarrage qui échoue dit pourquoi, sans montrer la valeur fautive.
sudo cp -p /opt/navireader/.env "$B/env"
sudo sed -i 's#^DISCORD_WEBHOOK=.*#DISCORD_WEBHOOK=https://exemple.fr/valeur-secrete#' /opt/navireader/.env
if SSH_ORIGINAL_COMMAND="deploy $GITHUB_SHA" deploiement/mise-a-jour.sh > "$B/sortie" 2>&1; then echo "aurait dû échouer"; exit 1; fi
if PATH="$B:$PATH" deploiement/deployer.sh > "$B/sortie2" 2>&1; then echo "aurait dû échouer"; exit 1; fi
for s in "$B/sortie" "$B/sortie2"; do
  grep "DISCORD_WEBHOOK n'est pas un webhook Discord" "$s"
  if grep valeur-secrete "$s"; then exit 1; fi
done
sudo cp -p "$B/env" /opt/navireader/.env
PATH="$B:$PATH" deploiement/deployer.sh

# Un extrait refusé par Caddy est retiré, et le précédent revient.
sudo cp /opt/sites/caddy/navireader.caddy "$B/bon"
echo "nimporte_quoi {" >> deploiement/navireader.caddy
git -c user.name=ci -c user.email=ci@localhost commit -qam essai
if PATH="$B:$PATH" deploiement/deployer.sh; then echo "aurait dû échouer"; exit 1; fi
sudo cmp /opt/sites/caddy/navireader.caddy "$B/bon"
docker stats --no-stream navireader
echo "TOUT EST BON"
