#!/usr/bin/env bash
# Facultatif, une seule fois, après deployer.sh : donne à GitHub Actions une clé dédiée,
# qui ne sait que mettre à jour ou ramener en arrière ce service (voir mise-a-jour.sh).
#   VPS=utilisateur@machine deploiement/cle-github.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${VPS:?VPS=utilisateur@machine deploiement/cle-github.sh}"
DEPOT=CelianF/metroreaderserver
command -v gh >/dev/null || { echo "Il manque gh : brew install gh" >&2; exit 1; }
gh auth status >/dev/null 2>&1 || gh auth login
HOTES=$(ssh-keygen -F "${VPS#*@}" | grep -v '^#') || { echo "Machine inconnue de known_hosts : fais d'abord un ssh $VPS" >&2; exit 1; }

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ssh-keygen -q -t ed25519 -N '' -C navireader-github -f "$T/cle"
# Relancé, le script remplace l'ancienne clé.
{ printf 'command="/opt/navireader/mise-a-jour",restrict %s\n' "$(cat "$T/cle.pub")"; cat deploiement/mise-a-jour.sh; } |
  ssh "$VPS" 'set -e; read -r ligne; sudo -n tee /opt/navireader/mise-a-jour >/dev/null
    sudo -n chown root:root /opt/navireader/mise-a-jour; sudo -n chmod 755 /opt/navireader/mise-a-jour
    f=~/.ssh/authorized_keys; umask 077; { grep -v " navireader-github$" $f || true; echo "$ligne"; } > $f.neuf
    cp $f $f.avant-navireader; mv $f.neuf $f'

# Contrôle : la clé doit refuser tout le reste.
if ssh -n -i "$T/cle" -o IdentitiesOnly=yes -o IdentityAgent=none "$VPS" id 2>/dev/null; then
  echo "La clé n'est pas bridée : je n'en fais rien. Retire la ligne navireader-github de authorized_keys." >&2; exit 1
fi
gh secret set DEPLOY_SSH_KEY -R "$DEPOT" < "$T/cle"
printf '%s\n' "$HOTES" | gh secret set DEPLOY_KNOWN_HOSTS -R "$DEPOT"
printf '%s' "$VPS" | gh secret set DEPLOY_TARGET -R "$DEPOT"
echo "C'est prêt : Actions > deployer > Run workflow."
