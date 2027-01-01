# Diagnostic de proxies — Scamalytics v3

Application web Python pour vérifier la connectivité d'une liste de proxies HTTP ou SOCKS5, relever leur IP de sortie et enrichir chaque IP distincte avec Scamalytics IP Fraud Risk API v3.

## Fonctions

- Vérification de l'IP de sortie et mesure de latence.
- 1, 3 ou 5 tentatives de connexion par proxy pour observer les éventuels changements d'IP.
- Une requête Scamalytics pour chaque IP de sortie distincte observée.
- Mode test (paramètre API \`test=1\`) ou mode live.
- Lecture des données Scamalytics et des sources tierces (IP2Proxy Lite/Premium, MaxMind, IPInfo, FireHOL, IPsum, Spamhaus, x4bnet, Google, AWS, Apple, DBIP et residential_proxy_DBI).
- Conservation du JSON brut renvoyé par Scamalytics pour ne pas perdre de champs ou de métadonnées.
- Inventaire des champs de la documentation v3.2 avec niveau d'accès, valeur retournée, champ Premium verrouillé, valeur nulle ou champ absent.
- Exports JSON, CSV et TXT.
- Aucun appel à Claude, OpenRouter ou à un service d'IA externe.

## Lancer en local

Python 3.10+ recommandé. Aucune dépendance externe.

\`\`\`bash
export APP_PASSWORD='choisir-un-mot-de-passe-long'
export HOST='127.0.0.1'
export PORT='8765'
python app.py
\`\`\`

Ouvrir ensuite \`http://127.0.0.1:8765\`. À chaque ouverture, l'interface demande le username, la clé API Scamalytics et le nœud associé au compte.

## Déploiement sur Render ou un autre hébergeur

Configurer ces variables dans les paramètres du service :

- \`HOST=0.0.0.0\`
- \`PORT\` fourni par la plateforme
- \`APP_PASSWORD\` : mot de passe long et unique pour protéger l'interface
- \`SCAMALYTICS_NODE\` : nœud par défaut (\`api12\` en Europe ou \`api11\` aux États-Unis)

La page demande les identifiants Scamalytics à chaque ouverture. Ils sont transmis au backend via HTTPS et gardés dans la mémoire vive du processus sous une session aléatoire HttpOnly/Secure, pendant 8 heures maximum. Ils ne sont écrits ni dans les variables Render, ni dans GitHub, ni dans le stockage local du navigateur. Un redémarrage du service efface les sessions. Le navigateur doit utiliser HTTPS pour envoyer le cookie de session.

L'authentification HTTP de l'application (\`APP_PASSWORD\`) reste distincte des identifiants Scamalytics : elle protège l'accès au site, tandis que le formulaire Scamalytics configure les appels API.

## Configuration Scamalytics

Le compte est lié au nœud choisi lors de l'inscription. Choisis ce même nœud dans le formulaire d'ouverture (\`api12\` ou \`api11\`). La requête utilise le chemin \`/v3/{username}\` et les paramètres \`key\` et \`ip\`. Le mode test ajoute \`test=1\`.

Scamalytics indique qu'un appel live réussi consomme un crédit. La limite fair-use du mode test est de 5 % de l'allocation mensuelle et les comptes gratuits sont limités à 250 appels test par mois. Le programme consulte chaque IP distincte observée : avec 3 tentatives et 3 IP différentes, il peut donc effectuer 3 appels API pour un proxy.

## Formats proxy acceptés

- \`username:password@host:port\`
- \`host:port@username:password\`
- \`host:port:username:password\`

Un port par défaut peut être saisi pour le format \`username:password@host\`. Il vaut mieux fournir le port exact indiqué par le fournisseur.

## Comprendre les résultats

Le score Scamalytics est un signal de risque IP, avec les bandes documentées suivantes : 0–19 faible, 20–59 moyen, 60–89 élevé, 90–100 très élevé.

Les diagnostics distinguent « À examiner » (score moyen/élevé ou liste noire), « Indicateurs réseau détectés » (VPN, Tor, datacenter, proxy ou infrastructure cloud), « Données partielles/insuffisantes » et l'absence de signal majeur. Un indicateur réseau n'est pas automatiquement une preuve de fraude.

La documentation v3.2 comporte des contradictions sur le niveau d'accès de `scamalytics_isp_score`, `scamalytics_isp_risk` et `scamalytics_proxy.is_resproxy` : la synthèse, les exemples Essential et la table de référence détaillée ne concordent pas. Le programme conserve ces valeurs si elles sont renvoyées, mais marque leur niveau d'accès comme « Documentation contradictoire » au lieu de garantir leur disponibilité en gratuit.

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
