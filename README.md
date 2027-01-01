# Scamalytics — réponses API brutes

Petite application web pour transmettre à Scamalytics les IP de sortie de proxies HTTP ou SOCKS5, récupérer le corps de réponse et l'enregistrer tel quel en JSON.

## Fonctionnement

1. Renseigner le username Scamalytics, la clé API et le nœud lié au compte (`api12` ou `api11`).
2. Coller une liste de proxies, une ligne par proxy.
3. Choisir HTTP ou SOCKS5, puis le mode Test ou Live.
4. L'application ouvre une connexion à chaque proxy pour relever son IP de sortie.
5. Elle effectue une requête Scamalytics pour chaque ligne et affiche le corps de réponse original.

Si le nœud sélectionné renvoie HTTP 404, l'application essaie automatiquement l'autre nœud officiel Scamalytics (api11/api12) une seule fois. Elle conserve le statut de chaque tentative et affiche le corps brut de la dernière réponse. Cela couvre le cas où le compte est rattaché à l'autre nœud ; si les deux renvoient 404, il faut vérifier le username exact fourni par Scamalytics.
6. Le bouton d'enregistrement télécharge un fichier JSON contenant l'IP de sortie, le statut HTTP et le corps de réponse brut pour chaque proxy.

L'application ne calcule aucun score, ne classe pas les IP, ne filtre aucun champ et n'interprète pas les données Scamalytics. Le corps reçu est conservé dans `scamalytics_raw_body`, y compris les réponses d'erreur HTTP renvoyées par Scamalytics. Les secrets API et les identifiants des proxies ne sont pas inclus dans le fichier exporté.

## Identifiants et sécurité

Le formulaire demande le username, la clé API et le nœud à chaque nouvelle ouverture du site. Les identifiants API sont gardés uniquement dans la mémoire vive du processus serveur pendant 8 heures maximum ou jusqu'au redémarrage. Ils ne sont pas stockés dans le navigateur, GitHub ou les variables Render. Le cookie de session est HttpOnly, Secure et SameSite=Strict.

L'accès au site est aussi protégé par `APP_PASSWORD`. Sur un hébergement public, cette variable doit être définie avec un mot de passe long et unique. La route `/health` reste publique pour le contrôle de santé de Render.

## Configuration locale

Python 3.10+ recommandé. Aucune dépendance externe.

```bash
export APP_PASSWORD='choisir-un-mot-de-passe-long'
export HOST='127.0.0.1'
export PORT='8765'
python app.py
```

Ouvrir ensuite `http://127.0.0.1:8765`.

## Déploiement Render

Configurer les variables suivantes :

- `HOST=0.0.0.0`
- `PORT` fourni par Render
- `APP_PASSWORD` : mot de passe du site
- `SCAMALYTICS_NODE` : nœud par défaut, api12 ou api11

Le nœud sélectionné dans le formulaire est utilisé pour l'appel API.

## Formats proxy acceptés

- `username:password@host:port`
- `host:port@username:password`
- `host:port:username:password`

Un port par défaut peut être saisi pour le format `username:password@host`.

## Mode Test et Live

Le mode Test ajoute le paramètre API `test=1). Le mode Live n'ajoute pas ce paramètre et peut consommer des crédits. Le quota et les règles d'utilisation sont déterminés par le compte Scamalytics.

## Tests

```bash
python -m unittest -v
```

Les tests couvrent le décodage HTTP, la session temporaire des identifiants, la construction des requêtes API et la conservation du corps brut des réponses, y compris les erreurs HTTP.
