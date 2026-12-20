# CloudTrace

Application locale d'analyse de journaux AWS CloudTrail. CloudTrace regroupe les événements par identité et par tranche de 15 minutes UTC. Il affiche les alertes et leur chronologie. Les résultats s'exportent en ZIP.

## Installation dans PyCharm

Utiliser CPython 3.14 standard, 64 bits. Dans PyCharm, ouvrir le dossier décompressé et créer un environnement virtuel avec cet interpréteur. Le fichier `.python-version` indique la version du projet.

Sous Windows, dans PowerShell, depuis le dossier du projet

```powershell
py -3.14 --version
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

Dans les réglages de PyCharm, choisir `.venv\Scripts\python.exe` comme interpréteur du projet. Lancer ensuite `main.py` avec Run. Ouvrir l'adresse locale affichée, généralement http://127.0.0.1:8501. Arrêter le serveur avec Stop ou Ctrl+C.

## Utilisation

1. Importer un journal JSON ou gzip depuis la page.
2. Lire le graphique de répartition et sélectionner une fenêtre dans le tableau. Le bouton « Afficher toutes les fenêtres » inclut les fenêtres normales.
3. Lire les règles déclenchées et la chronologie.
4. Cliquer sur « Exporter les résultats » pour télécharger le ZIP.

Les journaux de test se trouvent dans `data/examples/`. Le fichier `02_changement_droits.json` contient une demande de droits élevés. Le fichier `01_activite_normale.json` contient des activités de lecture.

Le lecteur accepte les objets `Records`, les listes d'événements et les exports `Events` contenant `CloudTrailEvent`. La limite est de 10 Mo avant et après décompression et de 20 000 événements. Chaque événement doit inclure `eventID`, `eventTime` avec fuseau, `eventName`, `eventSource` et une identité exploitable.

## Détection

Les 36 règles figurent dans `rules.py`. Les règles d'événement portent sur les demandes enregistrées, y compris les demandes en échec. Les règles de fenêtre comptent les événements d'une même identité sur un quart d'heure UTC.

| Domaine | Signaux |
| --- | --- |
| IAM | Politiques gérées et en ligne, droits élevés, autorisations `*` sur `*`, version par défaut, suppression de politique ou de limite, confiance des rôles, création d'utilisateur ou de rôle |
| Accès | Création, réactivation et suppression de clés, clé créée pour un autre utilisateur IAM, accès console, retrait MFA, compte racine, connexion sans MFA déclaré, rôle intercompte |
| Services AWS | Configuration et arrêt de CloudTrail, stockage CloudTrail, clés et politiques KMS, secrets et leurs politiques, politiques et blocage public S3 |
| Fenêtres | 4 échecs console, 3 IP lors d'échecs console, 40 événements, 12 actions distinctes, 5 IP, 5 accès refusés, 5 lectures de secrets, 2 créations de clés ou 5 modifications IAM |

Isolation Forest apprend les fenêtres normales d'apprentissage. Le seuil est le 97e percentile des scores bruts de validation normale. Le score affiché donne le rang du score brut sur cette référence, de 0 à 100. Une fenêtre est signalée si une règle se déclenche ou si son score brut dépasse le seuil. Le graphique compte les fenêtres signalées et normales.

## Export et audit

| Fichier | Contenu |
| --- | --- |
| `windows.csv` | Toutes les fenêtres, variables, scores et décisions |
| `alerts.csv` | Fenêtres signalées |
| `timeline.csv` | Événements normalisés et identifiants des règles |
| `audit.json` | Date, empreinte du fichier et décisions signalées |
| `settings.json` | Paramètres et définition du score |

Le journal local est écrit dans `var/audit.jsonl`. Il peut contenir des identifiants issus des fichiers importés. Les tableaux exportés contiennent aussi des identifiants et des adresses source.

## Essais et données

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe evaluate.py
```

Les journaux du corpus sont synthétiques. Les périodes d'apprentissage, de validation et de test contiennent 360, 120 et 180 fenêtres. Les étiquettes sont séparées des événements. `evaluate.py` écrit les mesures globales, par scénario et par identité dans `results/`. `generate_data.py` régénère le corpus.

La structure des journaux suit les [exemples AWS CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html). Le modèle utilise [IsolationForest de scikit-learn](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html).

## Fichiers

- `main.py` lance l'application.
- `app.py` contient l'interface Streamlit.
- `api.py` expose la lecture et le score via FastAPI.
- `engine.py` lit les journaux, calcule les scores et exporte les résultats.
- `rules.py` contient les règles de détection.
- `charts.py` dessine le graphique de répartition.
- `docs/` contient le rapport, les diapositives et le déroulé de démonstration.

## Schéma et conditions d'utilisation des données

Le corpus est fictif et généré par `generate_data.py`. Les journaux de démonstration sont aussi fictifs. Ils sont fournis pour les essais et la soutenance. Aucun journal d'un compte AWS réel n'est inclus. Le schéma suit les [exemples officiels AWS CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html), soumis aux [conditions AWS](https://aws.amazon.com/terms/).

| Champ | Type | Rôle |
| --- | --- | --- |
| `eventID` | chaîne | Identifiant unique de l'événement |
| `eventTime` | date ISO 8601 avec fuseau | Heure de l'événement |
| `eventName`, `eventSource` | chaînes | Action et service AWS |
| `userIdentity` | objet | Type, ARN et identifiant de l'acteur |
| `sourceIPAddress` | chaîne facultative | Adresse source |
| `requestParameters`, `responseElements` | objets facultatifs | Paramètres et résultat |
| `errorCode`, `errorMessage` | chaînes facultatives | Erreur de l'appel |

Les CSV d'étiquettes contiennent `identite`, `fenetre`, `scenario` et `debut_cas`. Les scénarios sont `normal`, `droits_admin`, `nouvelle_cle` et `echecs_connexion`. Les périodes chronologiques séparées sont définies dans `generate_data.py`. Seules les fenêtres normales d'apprentissage entraînent le modèle, et seules les fenêtres normales de validation fixent le seuil.

Le dépôt Git est inclus dans le dossier du projet. `git log --oneline` affiche son historique.

## API locale

Depuis le terminal du projet, lancer le serveur avec l'interpréteur Python 3.14 du projet.

```powershell
.\.venv\Scripts\python.exe -m uvicorn api:app --host 127.0.0.1 --port 8000
```

Envoyer le contenu brut d'un fichier JSON ou gzip à `POST /analyze`. La réponse contient les fenêtres, les événements et l'entrée d'audit. L'interface Streamlit reste accessible avec `main.py`.

```powershell
curl.exe -X POST http://127.0.0.1:8000/analyze -H "Content-Type: application/json" --data-binary "@data/examples/02_changement_droits.json"
```

Pour régénérer le rapport PDF, installer `docs/requirements.txt`, puis lancer `python docs/build_report.py` depuis la racine du projet.
