# CloudTrace

Application locale d'analyse de journaux AWS CloudTrail centrée sur les activités IAM. Le moteur compare des règles et Isolation Forest, puis affiche les fenêtres signalées et leur chronologie. L'utilisateur peut télécharger le journal chargé et exporter les résultats.

## Démarrer dans PyCharm

1. Décompresser le ZIP et ouvrir le dossier `CloudTrace` dans PyCharm.
2. Dans les réglages du projet, créer un environnement virtuel avec CPython 3.14 standard (64 bits) et le choisir comme interpréteur.
3. Dans le terminal du projet, installer les dépendances avec `python -m pip install --only-binary=:all: -r requirements.txt`.
4. Lancer `main.py` avec Run. Ouvrir l'adresse locale affichée, généralement http://127.0.0.1:8501.

Le projet ne demande aucun compte AWS. Pour arrêter le serveur, utiliser Stop dans PyCharm ou Ctrl+C dans le terminal.

## Utiliser l'application

1. Choisir un exemple ou sélectionner « Fichier local » pour importer un journal.
2. Consulter les fenêtres signalées. Sélectionner une ligne pour voir les indices et les événements associés.
3. Utiliser « Afficher toutes les fenêtres » pour voir aussi les fenêtres sans alerte.
4. Cliquer sur « Exporter les résultats » pour télécharger le ZIP.

Le lecteur accepte les fichiers JSON UTF-8 et gzip contenant un objet `Records`, une liste d'événements ou un export `Events` avec le champ `CloudTrailEvent`. La limite est de 10 Mo avant et après décompression et de 20 000 événements. Chaque événement doit inclure `eventID`, `eventTime` avec fuseau, `eventName`, `eventSource` et une identité exploitable.

## Résultats et audit

| Fichier exporté | Contenu |
| --- | --- |
| `windows.csv` | Toutes les fenêtres, variables, scores et décisions |
| `alerts.csv` | Fenêtres signalées par au moins une méthode |
| `timeline.csv` | Événements normalisés et identifiants de preuve |
| `audit.json` | Date, empreinte du fichier et décisions signalées |
| `settings.json` | Paramètres et définition du score |

Le journal local est écrit dans `var/audit.jsonl`. Il peut contenir des identifiants issus des fichiers importés. Les tableaux exportés contiennent aussi des identifiants et des adresses source.

## Méthodes

Une fenêtre regroupe une identité sur 15 minutes UTC. Les règles signalent une demande de rattachement de la politique AdministratorAccess, une création de clé ou au moins quatre échecs de connexion à la console.

Isolation Forest apprend les fenêtres normales d'apprentissage. Le seuil vient du 97e percentile des scores bruts de validation normale. Le score affiché donne le rang sur cette référence, de 0 à 100. Une fenêtre est signalée si une règle se déclenche ou si le score brut dépasse le seuil.

## Données et évaluation

Les journaux sont synthétiques. Le générateur reprend la structure décrite dans la [documentation AWS CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html). La [documentation scikit-learn](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html) décrit le modèle utilisé.

Les trois périodes de `data/corpus` contiennent 360, 120 et 180 fenêtres. Les CSV d'étiquettes sont séparés des événements. Les seuils utilisent la validation et les mesures utilisent le test. Les mêmes identités fictives peuvent apparaître dans plusieurs périodes.

```text
python generate_data.py
python evaluate.py
python -m unittest discover -s tests -v
```

La commande d'évaluation écrit les mesures globales, par scénario et par identité dans `results/`. Le délai correspond à la fin de fenêtre moins le début du cas détecté.

## Organisation

- `main.py` lance l'application depuis PyCharm.
- `app.py` contient l'interface Streamlit.
- `engine.py` contient la lecture, les règles, le modèle et l'export.
- `generate_data.py` et `evaluate.py` reproduisent les données et les mesures.
- `data/examples/` contient les journaux de démonstration.
- `docs/` contient le rapport, les diapositives et le déroulé de démonstration.

## Dépôt

Le rapport contient une répartition proposée du travail. Inscrire les contributions réelles des deux membres et leurs noms avant le dépôt. Ajouter les noms à la première diapositive si le jury le demande.

Pour modifier le rapport, éditer les textes dans `docs/build_report.py`, installer `reportlab==4.4.10` et lancer `python docs/build_report.py`. Les diapositives sont modifiables dans PowerPoint.
