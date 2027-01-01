# Diagnostic de proxies

Application web Python pour tester la connectivité de proxies HTTP et SOCKS5 et récupérer les rapports Scamalytics API v3.

## Fonctionnalités

- Teste chaque proxy trois fois et relève l'adresse IP de sortie et la latence.
- Interroge Scamalytics en mode live ou test.
- Exporte les résultats en JSON ou CSV.
- Ne dépend d'aucun service d'IA externe.

## Lancement

Python 3.10+ recommandé. Aucune dépendance externe.

```bash
export APP_PASSWORD='choisir-un-mot-de-passe-long'
python app.py
```

Ouvrir ensuite `http://localhost:8765`.

Sur un hébergement, définir impérativement `APP_PASSWORD` et configurer HTTPS via un reverse proxy. Ne pas exposer le serveur sans authentification.

## Configuration Scamalytics

Saisir le username, la clé API et le nœud attribué au compte (api11 ou api12) dans l'interface. La clé est transmise au backend pour la requête ; ne pas la publier dans le dépôt.

Le mode test ne consomme pas de crédits mais reste soumis aux quotas Scamalytics. Le mode live consomme des crédits.

## Formats proxy

- `username:password@host:port`
- `host:port@username:password`
- `host:port:username:password`

Le port doit être fourni par le fournisseur, sauf si un port par défaut est saisi dans l'interface.

## Limites

Un score ou un rapport Scamalytics décrit des signaux de risque liés à une adresse IP. Il ne garantit pas l'acceptation, la conformité ou l'absence de détection par un service tiers. Respecter les conditions d'utilisation des plateformes et les droits d'accès aux comptes.
