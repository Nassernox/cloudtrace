import json
import unittest
from types import SimpleNamespace
from xml.etree import ElementTree

import pandas as pd

from charts import pie_svg
from rules import ADMIN_POLICY, RULES, event_rules, wildcard_policy, window_rules


def hits(service, action, params=None, response=None, additional=None, **identity):
    actor = SimpleNamespace(type="IAMUser", userName="alice", arn=None, accountId="111")
    for key, value in identity.items():
        setattr(actor, key, value)
    event = SimpleNamespace(eventSource=service + ".amazonaws.com", eventName=action, userIdentity=actor)
    return event_rules(event, params or {}, response or {}, additional or {})


class RuleTests(unittest.TestCase):
    def test_event_rules(self):
        cases = [
            ("iam", "AttachUserPolicy", {"policyArn": ADMIN_POLICY}, "admin"),
            ("iam", "AttachRolePolicy", {"policyArn": "custom"}, "managed"),
            ("iam", "PutUserPolicy", {"policyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}, "wildcard"),
            ("iam", "SetDefaultPolicyVersion", {}, "policy_default"),
            ("iam", "DeletePolicy", {}, "policy_delete"),
            ("iam", "DeleteRolePermissionsBoundary", {}, "boundary"),
            ("iam", "UpdateAssumeRolePolicy", {}, "trust"),
            ("iam", "CreateUser", {}, "user"),
            ("iam", "CreateRole", {}, "role"),
            ("iam", "CreateAccessKey", {"userName": "bob"}, "key_other"),
            ("iam", "UpdateAccessKey", {"status": "Active"}, "key_active"),
            ("iam", "DeleteAccessKey", {}, "key_delete"),
            ("iam", "CreateLoginProfile", {}, "login_profile"),
            ("iam", "DeactivateMFADevice", {}, "mfa_remove"),
            ("sts", "AssumeRole", {"roleArn": "arn:aws:iam::222:role/example"}, "cross_account"),
            ("cloudtrail", "StopLogging", {}, "trail_stop"),
            ("cloudtrail", "UpdateTrail", {}, "trail_update"),
            ("cloudtrail", "DeleteEventDataStore", {}, "trail_store"),
            ("kms", "DisableKey", {}, "kms_disable"),
            ("kms", "PutKeyPolicy", {}, "kms_policy"),
            ("secretsmanager", "DeleteSecret", {}, "secret_change"),
            ("s3", "PutBucketPolicy", {}, "bucket_policy"),
            ("s3", "DeletePublicAccessBlock", {}, "public_block"),
        ]
        for service, action, params, expected in cases:
            with self.subTest(action=action):
                self.assertIn(expected, hits(service, action, params))
        self.assertIn("root", hits("sts", "GetCallerIdentity", type="Root"))
        self.assertIn("no_mfa", hits("signin", "ConsoleLogin", response={"ConsoleLogin": "Success"}, additional={"MFAUsed": "No"}))
        self.assertNotIn("no_mfa", hits("signin", "ConsoleLogin", response={"ConsoleLogin": "Success"}))

    def test_wildcard(self):
        self.assertTrue(wildcard_policy(json.dumps({"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": "*"}})))
        self.assertFalse(wildcard_policy({"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}))
        self.assertFalse(wildcard_policy("invalid"))

    def test_window_rules(self):
        block = pd.DataFrame({
            "rule_ids": [[] for _ in range(40)], "login_failure": [True] * 40,
            "ip": [f"192.0.2.{i+1}" for i in range(40)],
            "action": ["GetSecretValue"] * 5 + [f"Action{i}" for i in range(35)],
            "service": ["secretsmanager.amazonaws.com"] * 40,
            "denied": [True] * 40, "key": [True] * 40, "change": [True] * 40,
        })
        self.assertEqual(set(window_rules(block)), {"login_burst", "login_sources", "volume", "diversity", "sources", "denied", "secret_reads", "key_burst", "change_burst"})

    def test_charts(self):
        for a, n in [(0, 0), (0, 5), (5, 0), (1, 4), (4, 1)]:
            ElementTree.fromstring(pie_svg(a, n))
        self.assertEqual(len(RULES), 36)


if __name__ == "__main__":
    unittest.main()
