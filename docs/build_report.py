from pathlib import Path
from xml.sax.saxutils import escape
import csv
from reportlab.pdfgen import canvas
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph

root=Path(__file__).resolve().parents[1]
with (root/'results/general.csv').open(encoding='utf-8-sig') as f:
    metrics=list(csv.DictReader(f))
r,m=metrics
pages=[
("Introduction", [
("Projet","CloudTrace est une application locale d'analyse de journaux AWS CloudTrail. Elle regroupe les événements par identité et par fenêtre de 15 minutes, puis signale les fenêtres qui méritent un examen."),
("Question","Comment repérer les demandes sensibles et les séries d'appels inhabituelles dans un journal exporté ? CloudTrace applique des règles et une forêt d'isolement aux mêmes fenêtres."),
("Produit","L'utilisateur importe un fichier JSON ou gzip, consulte les fenêtres signalées et ouvre leur chronologie. Un export regroupe les résultats et les paramètres de l'analyse.")
]),
("Problème et périmètre",[
("Identités IAM","Les journaux contiennent des appels d'API et des événements de connexion. Une même opération peut avoir un usage légitime. Le contexte de l'identité, l'heure et les événements voisins aident à examiner une demande."),
("Scénarios","Le corpus contient des rattachements de la politique AdministratorAccess, des demandes de création de clé et des séries de connexions en échec. Des actions sensibles apparaissent aussi dans des fenêtres normales pour mesurer les fausses alertes."),
("Unité d'analyse","Une fenêtre correspond à une identité et à un quart d'heure UTC. Les événements sont affectés au début de leur intervalle. Une demande signalée reste un indice à vérifier.")
]),
("Architecture",[
("Lecture","Le moteur accepte les objets Records, les listes d'événements et les exports d'historique qui contiennent CloudTrailEvent. Il vérifie les champs utiles, les fuseaux et l'unicité des identifiants."),
("Traitement","Pandas regroupe les événements. Le moteur calcule les nombres d'appels, d'actions et de sources distinctes, ainsi que les demandes sensibles et les parts d'échecs et de modifications."),
("Sortie","Streamlit affiche les fenêtres et leurs événements. Le moteur produit un ZIP avec les tableaux et l'audit SHA-256. FastAPI expose aussi l'analyse en local.")
]),
("Données et préparation",[
("Source","Les événements du corpus sont générés par generate_data.py. Leur structure reprend les champs décrits dans la documentation AWS CloudTrail. Les identités et les adresses de documentation sont fictives."),
("Séparation","Le générateur crée 360 fenêtres pour l'apprentissage à partir du 1er janvier 2026, 120 pour la validation à partir du 6 janvier et 180 pour le test à partir du 9 janvier. Les périodes ne se chevauchent pas."),
("Étiquettes","Les CSV contiennent l'identité, le début de fenêtre, le scénario et le début du cas. Les étiquettes servent à choisir les fenêtres normales et à mesurer les résultats. Elles ne font pas partie des variables du modèle.")
]),
("Méthodes de détection",[
("Règles","Les 36 règles couvrent les politiques IAM, les clés, les accès, CloudTrail, KMS, S3 et Secrets Manager. Les règles de comptage portent sur les échecs, les sources, le volume, les actions et les modifications. Le détail indique les règles déclenchées."),
("Isolation Forest","La forêt de 150 arbres apprend sur les fenêtres normales d'apprentissage. La graine est fixée à 42. Le seuil est le 97e percentile des scores bruts des fenêtres normales de validation. Le score affiché donne le rang par rapport à cette référence."),
("Comparaison","Les deux méthodes sont évaluées séparément. Dans l'interface, une fenêtre est signalée si une règle se déclenche ou si le score brut dépasse le seuil. Le graphique compte les fenêtres.")
]),
("Réalisation et essais",[
("Exécution","Ouvrir le dossier dans PyCharm avec Python 3.14, installer requirements.txt et lancer main.py. Le serveur écoute sur 127.0.0.1. Le fichier README décrit les commandes et les formats acceptés."),
("Vérifications","Les tests couvrent les formats JSON et gzip, l'historique CloudTrail, les entrées invalides, les doublons, le regroupement et les alertes. Ils vérifient aussi le contenu du ZIP et le démarrage de l'interface."),
("Traçabilité","Chaque analyse conserve la date UTC, l'empreinte du fichier et le nombre de fenêtres signalées dans var/audit.jsonl. L'export inclut une copie de l'entrée d'audit et les réglages utilisés.")
]),
("Résultats du test",[
("Mesures",f"Sur 180 fenêtres, les règles obtiennent une précision de {float(r['précision']):.3f}, un rappel de {float(r['rappel']):.3f} et un F1 de {float(r['F1']):.3f}. Isolation Forest obtient une précision de {float(m['précision']):.3f}, un rappel de {float(m['rappel']):.3f} et un F1 de {float(m['F1']):.3f}."),
("Erreurs","Les règles signalent 15 fenêtres normales et ne manquent aucune fenêtre suspecte. Isolation Forest signale 4 fenêtres normales et manque 32 fenêtres suspectes. Par identité, les règles signalent 4 des 17 fenêtres normales de svc-inventaire et 3 des 15 de svc-backup. Des actions sensibles légitimes figurent dans ces fenêtres."),
("Délai","Les règles retrouvent 15/15 cas de droits, 15/15 créations de clé et 13/13 séries d'échecs. Isolation Forest en retrouve 6/15, 5/15 et 0/13. Pour les cas détectés, le délai moyen est de 5 minutes, de l'événement injecté à la fin de la fenêtre.")
]),
("Démonstration et limites",[
("Parcours","Importer un journal JSON ou gzip. Lire le graphique, sélectionner une fenêtre et consulter sa chronologie. Exporter les résultats et ouvrir alerts.csv et timeline.csv."),
("Fenêtres fixes","Des actions réparties de part et d'autre d'une limite de quart d'heure peuvent rester sous le seuil d'une règle de comptage. Le moteur analyse le fichier reçu en entier et ne suit pas un flux en direct."),
("Portée des règles","Les mesures du test portent sur trois scénarios : droits élevés, création de clé et échecs de connexion. Les autres règles sont vérifiées par les essais automatisés.")
]),
("Conclusion et références",[
("Bilan","CloudTrace fournit un parcours local complet, de l'import du journal à l'export des fenêtres et de leur chronologie. Sur ce test, la référence par règles obtient le meilleur rappel. Les deux sorties restent disponibles pour comparer leurs signaux."),
("Contributions du binôme","Membre 1 : données, règles et évaluation. Membre 2 : interface, exports et documentation."),
("Références","AWS, CloudTrail log file examples : https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html . Scikit-learn, IsolationForest : https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html . Les scripts et résultats accompagnent le rapport.")
])]
exhibits = [
    [("Entrée", "Journal CloudTrail JSON ou gzip"), ("Analyse", "Fenêtres UTC de 15 minutes"), ("Sortie", "Tableaux CSV et audit JSON")],
    [("IAM", "Politiques, clés et accès"), ("Services", "CloudTrail, KMS, S3 et secrets"), ("Fenêtres", "Échecs, volume et sources")],
    [("01", "Validation et normalisation"), ("02", "Regroupement et calcul des scores"), ("03", "Affichage et export")],
    [("Apprentissage", "360 fenêtres"), ("Validation", "120 fenêtres"), ("Test", "180 fenêtres")],
    [("Règles", "Déclenchement sur un signal défini"), ("Isolation Forest", "150 arbres, graine 42"), ("Seuil", "97e percentile de validation normale")],
    [("Démarrage", "python main.py"), ("Tests", "python -m unittest discover -s tests -v"), ("Évaluation", "python evaluate.py")],
    [("Règles", "Rappel 100 % pour les trois scénarios"), ("Isolation Forest", "40 % droits, 33,3 % clés, 0 % échecs"), ("Données", "results/scenarios.csv et identites.csv")],
    [("1", "Importer un journal"), ("2", "Lire le graphique et le détail"), ("3", "Exporter les résultats")],
    [("Code", "engine.py, app.py, main.py"), ("Essais", "tests/test_cloudtrace.py"), ("Mesures", "results/general.csv et tableaux associés")],
]
W,H=A4
ink=colors.HexColor('#20332e'); green=colors.HexColor('#176a59'); muted=colors.HexColor('#52655e'); line=colors.HexColor('#cbd8cf')
c=canvas.Canvas(str(root/'docs/Rapport_CloudTrace.pdf'),pagesize=A4)
c.setTitle('CloudTrace - Rapport de projet')
style=ParagraphStyle('body',fontName='Helvetica',fontSize=13,leading=21,textColor=ink,splitLongWords=True)
for page,(title,sections) in enumerate(pages,1):
    c.setFillColor(green); c.rect(42,H-45,24,4,fill=1,stroke=0)
    c.setFont('Helvetica-Bold',11); c.setFillColor(ink); c.drawString(75,H-46,'CloudTrace')
    c.setFont('Helvetica',10); c.setFillColor(muted); c.drawRightString(W-42,H-46,'IA pour la cybersécurité')
    c.setFillColor(ink); c.setFont('Times-Roman',31); c.drawString(42,H-112,title)
    c.setStrokeColor(line); c.line(42,H-130,W-42,H-130)
    y=H-160
    for heading,body in sections:
        c.setFillColor(green); c.setFont('Helvetica-Bold',13); c.drawString(42,y,heading)
        y-=13
        p=Paragraph(escape(body),style)
        _,h=p.wrap(W-84,700)
        p.drawOn(c,42,y-h); y-=h+36
    y-=3
    c.setFillColor(green); c.setFont('Helvetica-Bold',11); c.drawString(42,y,'Repères')
    y-=14
    for label,value in exhibits[page-1]:
        c.setStrokeColor(line); c.line(42,y,W-42,y)
        c.setFillColor(ink); c.setFont('Helvetica-Bold',11); c.drawString(42,y-20,label)
        c.setFont('Helvetica',11); c.drawString(190,y-20,value)
        y-=32
    assert y>55,(page,y)
    c.setStrokeColor(line); c.line(42,45,W-42,45)
    c.setFont('Helvetica',9); c.setFillColor(muted); c.drawString(42,30,'Rapport de projet')
    c.drawRightString(W-42,30,f'{page} / {len(pages)}')
    c.showPage()
c.save()
