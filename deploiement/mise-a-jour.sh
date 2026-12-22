#!/usr/bin/env bash
# Sur le VPS (/opt/navireader/mise-a-jour), la seule chose que peut lancer la clé de GitHub :
#   command="/opt/navireader/mise-a-jour",restrict ssh-ed25519 …
#   deploy <sha>   construit l'image depuis ce commit du dépôt public, et y passe si elle répond
#   rollback       revient à l'image précédente
# Volontairement hors de portée de cette clé : compose.yml, Caddy et .env, qui ne changent que
# par deployer.sh. Un dépôt compromis n'atteint donc que ce conteneur, pas la machine.
set -euo pipefail
D=/opt/navireader
read -r ordre sha reste <<<"${SSH_ORIGINAL_COMMAND:-}"

# Ces lignes finissent dans le journal d'Actions, qui est public : ni adresse, ni clé.
journaux() {
  echo "== Journaux du conteneur" >&2
  sudo -n docker logs --tail 30 navireader 2>&1 </dev/null | sed -E 's#https?://[^ ]+#[adresse]#g; s/[0-9a-fA-F]{32,}/[hexa]/g' >&2 || true
}
lancer() {
  sudo -n docker compose -p navireader --project-directory $D/source up -d --no-build --wait </dev/null ||
    { journaux; return 1; }
}
revenir() {
  sudo -n docker image inspect navireader:precedent >/dev/null
  sudo -n docker tag navireader:precedent navireader:courant
  lancer
}

exec 9>"$HOME/.navireader-mise-a-jour.lock"; flock -n 9 || { echo "Un déploiement est déjà en cours." >&2; exit 1; }
case "$ordre" in
  deploy)
    [[ -z "${reste:-}" && "${sha:-}" =~ ^[0-9a-f]{40}$ ]] || { echo "refusé" >&2; exit 1; }
    T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
    curl -fsSL --max-time 60 --max-filesize 20000000 "https://codeload.github.com/CelianF/metroreaderserver/tar.gz/$sha" |
      tar xz -C "$T" --strip-components=1
    sudo -n docker build -q -t "navireader:$sha" "$T"
    sudo -n docker tag navireader:courant navireader:precedent
    sudo -n docker tag "navireader:$sha" navireader:courant
    sudo -n docker rmi "navireader:$sha" >/dev/null
    lancer || { echo "Le nouveau conteneur ne répond pas : retour arrière." >&2; revenir; exit 1; }
    echo "En ligne : $sha" ;;
  rollback) revenir; echo "Image précédente remise en ligne." ;;
  *) echo "refusé" >&2; exit 1 ;;
esac
