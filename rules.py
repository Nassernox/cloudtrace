"""CloudTrace's event and 15-minute window rules."""
import ipaddress
import json
from urllib.parse import unquote

ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
PRIVILEGED = {ADMIN_POLICY, "arn:aws:iam::aws:policy/PowerUserAccess",
              "arn:aws:iam::aws:policy/IAMFullAccess"}
ATTACH = {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"}
INLINE = {"PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"}
REMOVE_BOUNDARY = {"DeleteUserPermissionsBoundary", "DeleteRolePermissionsBoundary"}
POLICY_DELETE = {"DeleteUserPolicy", "DeleteRolePolicy", "DeleteGroupPolicy", "DeletePolicy"}
KEY_CHANGES = {"CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey"}

RULES = {
    "admin": "Rattachement d'une politique à droits élevés",
    "managed": "Rattachement d'une politique gérée",
    "inline": "Écriture d'une politique IAM intégrée",
    "wildcard": "Politique IAM avec autorisations * sur *",
    "policy_default": "Modification de la version par défaut d'une politique",
    "policy_delete": "Suppression d'une politique IAM",
    "boundary": "Suppression d'une limite d'autorisations",
    "trust": "Modification de la relation de confiance d'un rôle",
    "user": "Création d'un utilisateur IAM",
    "role": "Création d'un rôle IAM",
    "key": "Création d'une clé d'accès",
    "key_active": "Réactivation d'une clé d'accès",
    "key_delete": "Suppression d'une clé d'accès",
    "key_other": "Création d'une clé pour un autre utilisateur IAM",
    "login_profile": "Création ou modification d'un accès console",
    "mfa_remove": "Retrait d'un dispositif MFA",
    "root": "Activité du compte racine",
    "no_mfa": "Connexion console réussie sans MFA déclaré",
    "cross_account": "Demande de rôle dans un autre compte",
    "trail_stop": "Arrêt ou suppression d'un journal CloudTrail",
    "trail_update": "Modification de la configuration CloudTrail",
    "trail_store": "Arrêt ou suppression d'un stockage CloudTrail",
    "kms_disable": "Désactivation ou suppression planifiée d'une clé KMS",
    "kms_policy": "Modification d'une politique de clé KMS",
    "secret_change": "Suppression ou modification d'une politique de secret",
    "bucket_policy": "Modification d'une politique de compartiment S3",
    "public_block": "Suppression d'un blocage d'accès public S3",
    "login_burst": "Au moins 4 échecs de connexion console",
    "login_sources": "Échecs de connexion depuis au moins 3 adresses IP",
    "volume": "Au moins 40 événements dans la fenêtre",
    "diversity": "Au moins 12 actions distinctes dans la fenêtre",
    "sources": "Au moins 5 adresses IP dans la fenêtre",
    "denied": "Au moins 5 accès refusés dans la fenêtre",
    "secret_reads": "Au moins 5 lectures de secrets dans la fenêtre",
    "key_burst": "Au moins 2 créations de clés dans la fenêtre",
    "change_burst": "Au moins 5 modifications IAM dans la fenêtre",
}


def wildcard_policy(document):
    if isinstance(document, str):
        try:
            document = json.loads(unquote(document))
        except (ValueError, TypeError):
            return False
    if not isinstance(document, dict):
        return False
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return False
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        actions, resources = statement.get("Action", []), statement.get("Resource", [])
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        if isinstance(actions, list) and isinstance(resources, list) and "*" in actions and "*" in resources:
            return True
    return False


def event_rules(event, params, response, additional):
    service, action = event.eventSource, event.eventName
    identity = event.userIdentity
    hits = []
    if identity.type == "Root":
        hits.append("root")
    if service == "iam.amazonaws.com":
        if action in ATTACH:
            hits.append("admin" if params.get("policyArn") in PRIVILEGED else "managed")
        if action in INLINE:
            hits.append("inline")
        if action in INLINE | {"CreatePolicy", "CreatePolicyVersion"} and wildcard_policy(params.get("policyDocument")):
            hits.append("wildcard")
        if action == "SetDefaultPolicyVersion" or (
            action == "CreatePolicyVersion" and str(params.get("setAsDefault")).lower() == "true"
        ):
            hits.append("policy_default")
        if action in POLICY_DELETE:
            hits.append("policy_delete")
        if action in REMOVE_BOUNDARY:
            hits.append("boundary")
        if action == "UpdateAssumeRolePolicy":
            hits.append("trust")
        if action == "CreateUser":
            hits.append("user")
        if action == "CreateRole":
            hits.append("role")
        if action == "CreateAccessKey":
            hits.append("key")
            actor = identity.userName or (identity.arn or "").rsplit("/", 1)[-1]
            target = params.get("userName")
            if identity.type == "IAMUser" and actor and isinstance(target, str) and target != actor:
                hits.append("key_other")
        if action == "UpdateAccessKey" and params.get("status") == "Active":
            hits.append("key_active")
        if action == "DeleteAccessKey":
            hits.append("key_delete")
        if action in {"CreateLoginProfile", "UpdateLoginProfile"}:
            hits.append("login_profile")
        if action in {"DeactivateMFADevice", "DeleteVirtualMFADevice"}:
            hits.append("mfa_remove")
    if service == "signin.amazonaws.com" and action == "ConsoleLogin":
        if response.get("ConsoleLogin") == "Success" and str(additional.get("MFAUsed")).lower() == "no":
            hits.append("no_mfa")
    if service == "sts.amazonaws.com" and action == "AssumeRole":
        target = params.get("roleArn")
        account = target.split(":")[4] if isinstance(target, str) and len(target.split(":")) > 4 else None
        if account and identity.accountId and account != identity.accountId:
            hits.append("cross_account")
    if service == "cloudtrail.amazonaws.com":
        if action in {"StopLogging", "DeleteTrail"}:
            hits.append("trail_stop")
        if action == "UpdateTrail":
            hits.append("trail_update")
        if action in {"StopEventDataStoreIngestion", "DeleteEventDataStore"}:
            hits.append("trail_store")
    if service == "kms.amazonaws.com":
        if action in {"DisableKey", "ScheduleKeyDeletion"}:
            hits.append("kms_disable")
        if action == "PutKeyPolicy":
            hits.append("kms_policy")
    if service == "secretsmanager.amazonaws.com" and action in {
        "DeleteSecret", "PutResourcePolicy", "DeleteResourcePolicy"
    }:
        hits.append("secret_change")
    if service == "s3.amazonaws.com":
        if action in {"PutBucketPolicy", "DeleteBucketPolicy"}:
            hits.append("bucket_policy")
        if action == "DeletePublicAccessBlock":
            hits.append("public_block")
    return hits


def valid_ip(value):
    try:
        return bool(ipaddress.ip_address(value))
    except ValueError:
        return False


def window_rules(block):
    hits = {rule for values in block["rule_ids"] for rule in values}
    failures = block[block["login_failure"]]
    ips = {ip for ip in block["ip"] if valid_ip(ip)}
    login_ips = {ip for ip in failures["ip"] if valid_ip(ip)}
    if len(failures) >= 4:
        hits.add("login_burst")
    if len(login_ips) >= 3:
        hits.add("login_sources")
    if len(block) >= 40:
        hits.add("volume")
    if block["action"].nunique() >= 12:
        hits.add("diversity")
    if len(ips) >= 5:
        hits.add("sources")
    if int(block["denied"].sum()) >= 5:
        hits.add("denied")
    secret_reads = (block["service"].eq("secretsmanager.amazonaws.com") & block["action"].eq("GetSecretValue")).sum()
    if secret_reads >= 5:
        hits.add("secret_reads")
    if int(block["key"].sum()) >= 2:
        hits.add("key_burst")
    if int(block["change"].sum()) >= 5:
        hits.add("change_burst")
    return [key for key in RULES if key in hits]


def reasons_for(ids):
    return [RULES[key] for key in ids]
