# Diagnostic de proxies — Scamalytics v3

Application web Python pour vérifier la connectivité d'une liste de proxies HTTP ou SOCKS5, relever leur IP de sortie et enrichir chaque IP distincte avec Scamalytics IP Fraud Risk API v3.

## Fonctions

- Vérification de l'IP de sortie et mesure de latence.
- 1, 3 ou 5 tentatives de connexion par proxy pour observer les éventuels changements d'IP.
- Une requête Scamalytics pour chaque IP de sortie distincte observée.
- Mode test (paramètre API \`test=1\`) ou mode live.
- Lecture des données Scamalytics et des sources tierces (IP2Proxy Lite/Premium, MaxMind, IPInfo, FireHOL, IPsum, Spamhaus, x4bnet, Google, AWS, Apple, DBIP et residential_proxy_DBI).
- Conservation du JSON brut renvoyé par Scamalytics pour ne pas perdre de champs ou de métadonnées.
- Exports JSON, CSV et TXT.
- Aucun appel à Claude, OpenRouter ou à un service d'IA externe.

## Lancer en local

Python 3.10+ recommandé. Aucune dépendance externe.

\`\`\`bash
export APP_PASSWORD='choisir-un-mot-de-passe-long'
python app.py
\`\`\`

Ouvrir \`http://127.0.0.1:8765\`.

Le serveur écoute sur \`127.0.0.1\` par défaut, donc uniquement sur la machine locale.

## Déploiement sur un hébergeur

Pour rendre le serveur accessible par le service d'hébergement, configurer :

- \`HOST=0.0.0.0\`
- \`PORT\` fourni par la plateforme
- \`APP_PASSWORD\` avec un mot de passe long et unique

L'application refuse de démarrer sur une interface publique si \`APP_PASSWORD\` n'est pas défini. Utiliser HTTPS côté hébergeur ou reverse proxy. Ne jamais déposer la clé API Scamalytics dans le dépôt GitHub.

Un modèle de déploiement Render est disponible dans \`render.yaml\`. Après avoir créé le service, ajoute le secret \`APP_PASSWORD\` dans les variables d'environnement Render.

## Configuration Scamalytics

Dans l'interface, saisir le username et la clé API. Choisir le nœud lié au compte au moment de l'inscription :

- Europe : \`api12.scamalytics.com/v3/\`
- États-Unis : \`api11.scamalytics.com/v3/\`

La requête utilise le chemin \`/v3/{username}\` et les paramètres \`key\` et \`ip\`. Le mode test ajoute \`test=1\`.

Scamalytics indique qu'un appel live réussi consomme un crédit. La limite fair-use du mode test est de 5 % de l'allocation mensuelle et les comptes gratuits sont limités à 250 appels test par mois. Le programme consulte chaque IP distincte observée : avec 3 tentatives et 3 IP différentes, il peut donc effectuer 3 appels API pour un proxy.

## Formats proxy acceptés

- \`username:password@host:port\`
- \`host:port@username:password\`
- \`host:port:username:password\`

Un port par défaut peut être saisi pour le format \`username:password@host\`. Il vaut mieux fournir le port exact indiqué par le fournisseur.

## Comprendre les résultats

Le score Scamalytics est un signal de risque IP, avec les bandes documentées suivantes : 0–19 faible, 20–59 moyen, 60–89 élevé, 90–100 très élevé.

Les indicateurs réseau (VPN, datacenter, proxy résidentiel, AWS, Google, iCloud, proxy public ou Tor) sont affichés séparément des signalements de listes noires et du score. Une IP appartenant à AWS ou à Google n'est pas, à elle seule, une preuve de fraude.

Les champs Premium peuvent apparaître sous forme de placeholders sur un compte Essential. L'interface normalise ces placeholders en valeurs indisponibles, tandis que le rapport brut conserve la réponse API originale.

Un résultat favorable ne garantit ni l'acceptation ni l'absence de détection par une plateforme tierce. Ce diagnostic ne remplace pas le respect des conditions d'utilisation des services concernés.

## Tests

Exécuter localement :

\`\`\`bash
python -m unittest -v
\`\`\`

Les tests unitaires utilisent des réponses fictives construites à partir du schéma de la documentation. Ils ne remplacent pas un test réel avec une clé Scamalytics active et un proxy fonctionnel.

La route de santé \`/health\` renvoie \`{"status":"ok"}\`.
