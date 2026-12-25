# Serveur de NaviReader

Le serveur qui partage, entre les utilisateurs de [NaviReader](https://github.com/CelianF/metroreader),
les arrêts que le référentiel ne sait pas nommer. Il sert aussi la
[politique de confidentialité](https://navireader.transiplan.fr/confidentialite/) de l'app ([`site/`](site/)). Il est public pour que chacun puisse vérifier
ce qu'il fait de ce qu'il reçoit.

API : `https://navireader.transiplan.fr/v1/`. La liste des arrêts n'est servie qu'à l'app, par une
demande signée avec App Attest : lisible par tous, elle montrerait, tant que peu de gens partagent,
les quartiers où ils passent. Les noms sont sous
[ODbL 1.0](https://opendatacommons.org/licenses/odbl/1-0/), source Île-de-France Mobilités et contributeurs.

## Ce que l'app envoie

Seulement si l'utilisateur a dit oui, et seulement les arrêts qu'il a nommés lui-même :

| Champ | Exemple |
|---|---|
| exploitant, mode, ligne, course, code | ce que la carte annonce de l'arrêt |
| nom | « Porte d'Orléans » |
| origine | choisi dans une liste, GPS, tapé, confirmation d'un nom reçu |
| gps | oui ou non : la position du scan tombait sur cet arrêt |
| tag | une empreinte différente pour chaque arrêt, tirée d'un secret gardé par l'iPhone |
| jeton | jeton DeviceCheck, relayé à Apple si cette option est configurée, jamais gardé |

Jamais le numéro de carte, l'heure d'une validation ou la position.

**« Signaler un problème »** est à part, et marche partage éteint : c'est l'utilisateur qui l'envoie. Partent
la sorte de problème, son texte, un contact s'il en laisse un, l'environnement que le formulaire affiche
(modèle, système, version, langue, réglages de l'app), et la capture ou les pass qu'il joint. Le serveur relaie le tout sur le Discord de modération et n'en garde rien.
Un `.metropass` joint contient, lui, la carte et ses trajets.

**« Patchs officiels »**, allumé d'origine et refusable dans les Réglages, ne fait que recevoir les tables de
l'app : partent leurs empreintes, qui ne disent que la version de l'app et les patchs déjà reçus, et la preuve App Attest.

## Ce que le serveur peut savoir, et ce qu'il ne peut pas

**La base ne relie pas les arrêts d'un même appareil.** Le `tag` change d'un arrêt à l'autre.
L'identifiant de l'appareil est joint à chaque voix, mais scellé (X25519, `SealedBox` de libsodium)
avec une clé publique : la clé privée n'est pas sur le serveur. Aucune heure, seulement la semaine.
Aucune adresse IP sur disque ni dans les journaux.

**La base est chiffrée sur disque** (SQLCipher, AES-256), sauvegardes comprises.

Les limites, dites franchement :

- La clé de la base est sur le même serveur, qui doit bien l'ouvrir. Le chiffrement protège une
  sauvegarde ou un disque volés, pas un serveur dont un attaquant aurait pris le contrôle. Même
  alors, les voix déjà enregistrées restent scellées.
- Au moment où un lot arrive, le programme voit qu'il vient d'un seul appareil. Il ne le note
  nulle part, mais un serveur modifié pourrait le faire. L'adresse IP est lue en mémoire pour les quotas.
- Qui détient la clé de modération **et** la base peut relier les voix d'un appareil. C'est ce qui
  permet de retirer tout ce qu'a envoyé un spammeur.
- Les alertes Discord sont groupées et mélangées, mais un lot d'une heure creuse peut venir
  d'une seule personne.
- Une app authentifiée reçoit la liste entière, sans auteur ni date. Quelqu'un qui forcerait son propre
  iPhone pourrait la lire ; plus il y a de contributeurs, moins elle désigne quelqu'un.
- C'est donc anonyme pour le public et pour le serveur, pseudonyme au sens du RGPD.

## Conflits

Une voix par appareil et par arrêt, remplacée s'il change d'avis. Son poids dépend de l'origine :

| Origine | Poids |
|---|---:|
| Liste de la ligne, confirmée par le GPS | 4 |
| GPS sur le rail (les gares sont loin les unes des autres) | 4 |
| Liste de la ligne, ou GPS sur une ligne connue | 3 |
| Tapé, reconnu au référentiel (+1 si le GPS confirme), ou GPS sans ligne connue | 2 |
| Confirmation d'un nom reçu (+1 si le GPS confirme) | 1 |
| Texte libre hors référentiel, ou origine inconnue | 1 |

| État | Condition | Dans l'app |
|---|---|---|
| `a_confirmer` | un seul appareil | affiché tout de suite, marqué comme tel |
| `confirme` | au moins deux appareils pour le nom de tête | affiché |
| `conteste` | la tête vaut moins du double du deuxième | le code, et les noms proposés |
| `tranche` | choix de la modération | affiché, rouvert par trois voix contraires reçues les semaines suivantes |

Un valideur déréglé écrit le même code à des arrêts différents : ses voix s'éparpillent sur
plusieurs noms, quand celles du bon arrêt s'additionnent.

Un nom tapé est d'abord comparé aux arrêts de la ligne, fautes de frappe comprises. Deux noms dont
les nombres diffèrent ne se confondent jamais (T3 et T4). Sinon il passe s'il a la forme d'un nom
d'arrêt ; liens, numéros de téléphone et répétitions sont refusés. Voir [`noms.py`](navireader/noms.py).

## Sécurité

- **App Attest** : seul un appareil dont Apple a certifié l'app et la clé peut lire la liste ou écrire, et chaque
  envoi et chaque lecture de la liste sont signés, avec un défi de cinq minutes et un compteur contre le rejeu.
- **Quotas** : 100 arrêts par appareil et par jour, 10 requêtes par minute ; 60 requêtes par minute
  et 30 inscriptions par heure et par IP ; 5 000 écritures par jour au total. La lecture continue quand
  l'écriture s'arrête.
- **Taille** : 64 Ko par requête, 100 arrêts par lot, 8 noms par arrêt, base plafonnée à 500 Mo avec
  alerte à 80 %, 7 sauvegardes, appareils oubliés après un an.
- **Conteneur** : sans root, système de fichiers en lecture seule, aucun port ouvert, 160 Mo.
- **Panneau de modération** (`/admin`) : fermé sans passkey. Une passkey ne s'enregistre qu'avec une clé à usage
  unique, valable 15 minutes, tirée sur le VPS ou par quelqu'un qui a déjà un accès. Sessions en mémoire, fermées après
  30 minutes sans geste, cookie `SameSite=Strict`, aucun script extérieur. Il ne montre ni appareil ni voix isolée :
  relier ou bannir demande toujours la clé privée de modération, qui n'est pas sur le serveur.

## Développer

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest
python3 outils/referentiel.py ../metroreader/metroreader/Data   # après une mise à jour des tables de l'app
python3 outils/donnees_app.py ../metroreader/metroreader/Data   # après une retouche de ses autres tables
```

## Déployer

Depuis un ordinateur qui a accès au VPS :

```bash
VPS=utilisateur@machine deploiement/deployer.sh
```

Pour déployer ensuite depuis GitHub (Actions > deployer), une seule fois :

```bash
VPS=utilisateur@machine deploiement/cle-github.sh
```

La clé créée est bridée sur le VPS à [`mise-a-jour.sh`](deploiement/mise-a-jour.sh) : elle met à jour
ce conteneur ou revient en arrière, rien d'autre. `compose.yml`, Caddy et `.env` ne changent que par
`deployer.sh`, comme la page de confidentialité.

Le premier passage de `deployer.sh` crée les secrets et demande le webhook Discord. La clé privée de modération reste
dans `~/.navireader/moderation.key` : la garder, avec une copie de `CLE_BASE`, dans un gestionnaire de
mots de passe. Pour que le bannissement survive à une réinstallation, ajouter les variables `DC_*` de
[`.env.example`](.env.example).

## Changer un prix ou un forfait dans l'app

Les tables de [`donnees/app/`](donnees/app) remplacent celles que l'app embarque, sauf chez ceux
qui ont refusé les patchs officiels, sans passer par l'App Store. Depuis GitHub : modifier le fichier, valider, attendre que
les tests passent, puis Actions > deployer. L'app les prend dans l'heure et s'en sert au lancement suivant.

- **Un prix** : `Prix.json`. `prix` en euros ; sans lui, l'app sait la période mais pas le montant.
- **Un forfait** : `Tariffs.json` pour son code et son nom, `Prix.json` pour sa période et son prix.
- **Toute autre table de l'app** : la déposer ici sous le même nom (`NavigoLines.json`…). La retirer rend
  à l'app la sienne. Une table que l'app ne sait pas lire est ignorée.

Chaque déploiement qui change une table donne un nouveau numéro de patch, que l'app affiche avec sa date.

Les règles publiées depuis le panneau se posent par-dessus ces tables. Pour les reporter dans l'app, les exporter
(Mon accès), puis `python3 outils/reporter_regles.py regles.json ../metroreader/metroreader/Data`.

Reporter ensuite le changement dans l'app, pour les nouvelles installations, hors ligne au premier lancement, et ceux qui les refusent.

## Modérer

Sur <https://navireader.transiplan.fr/admin> : arrêts envoyés, contradictions, règles de lecture, avancement par ligne
et par réseau, publication d'un patch. Pour donner un accès :

```bash
ssh VPS sudo docker exec navireader python -m navireader.admin cle-panneau Prénom
```

`oublier-passkeys` retire tous les accès. Le reste marche aussi en ligne de commande :

```bash
ssh VPS sudo docker exec navireader python -m navireader.admin liste conteste
ssh VPS "sudo docker exec navireader python -m navireader.admin trancher '236|Bus urbain|C01234|12' 'Bon nom'"
```

Bannir un spammeur et effacer tous ses envois : voir l'en-tête de [`outils/moderation.py`](outils/moderation.py).
