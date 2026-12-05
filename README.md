# Vérif P-256

Vérifie si la chaîne de certificats d'un site dépend d'une autorité de certification (AC) dont la clé est **ECDSA P-256**.

Google a annoncé qu'à partir du **15 mars 2027**, Chrome prévoit de ne plus faire confiance aux clés d'AC ECDSA P-256 et d'afficher une page d'avertissement plein écran pour les sites dont le certificat en dépend.
Source : [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)

## Fonctionnement

Une page statique ne peut pas lire la chaîne TLS d'un autre site. Le travail est donc réparti ainsi :

| Élément | Rôle |
|---|---|
| `index.html` | Page GitHub Pages : recherche, liste des résultats, export CSV |
| `scanner/verif_p256.py` | Analyse : connexion TLS, récupération de la chaîne, algorithme de chaque clé |
| `.github/workflows/verifier.yml` | Analyse à la demande, déclenchée par une issue « Vérifier un site » |
| `.github/workflows/scan.yml` | Analyse chaque lundi des sites de `domains.txt` et de ceux déjà connus |
| `data/results.json` | Résultats lus par la page |

Depuis la page, un domaine absent des résultats affiche un bouton **Lancer l'analyse**, qui ouvre une issue préremplie. L'Action analyse le site, publie le résultat en commentaire, met à jour `data/results.json` et ferme l'issue. Seuls le propriétaire et les collaborateurs du dépôt peuvent déclencher une analyse.

## Verdicts

| Verdict | Signification |
|---|---|
| 🔴 Concerné | Un certificat intermédiaire ou racine a une clé P-256 : nouveau certificat requis avant l'échéance |
| 🟡 À surveiller | Seule la clé du serveur (feuille) est P-256 : non bloquant, mais Google recommande d'en changer |
| 🟢 OK | Aucune clé P-256 dans la chaîne |
| ⚪ Erreur | Connexion TLS impossible depuis GitHub |

## Mise en route

1. **Settings → Pages** : *Deploy from a branch*, branche `main`, dossier `/ (root)`.
2. **Settings → Actions → General → Workflow permissions** : *Read and write permissions* (si les Actions n'arrivent pas à pousser).
3. Modifier `domains.txt` : chaque modification lance une analyse.

## Utilisation locale (sites internes)

Les sites internes ne sont pas joignables depuis GitHub. Le script fonctionne aussi en local :

```bash
pip install cryptography
python scanner/verif_p256.py exemple.com intranet.exemple.local:8443
python scanner/verif_p256.py -f domains.txt --json > resultats.json
python scanner/verif_p256.py -f domains.txt --cafile ca-interne.pem --strict   # code 1 si un site est concerné
```

Python 3.13+ recommandé ; avec une version plus ancienne, le script se rabat sur `openssl s_client`.

## Limites

- La chaîne analysée est celle que Python construit avec le magasin de confiance Ubuntu. Chrome utilise son propre magasin et peut choisir un autre chemin (certificats croisés). En cas de doute, ouvrez le visualiseur de certificats de Chrome.
- Le billet de Google ne précise pas si la mesure vise les racines, les intermédiaires ou les deux ; l'outil signale les deux.
