#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

PATH = Path(__file__).with_name("validate-mtls-database-urls.py")
spec = importlib.util.spec_from_file_location("mtls_db_url_policy", PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def good_urls():
    names = module.NAMES
    dbs = ("keel_ea_test", "keel_witness_test", "keel_account_anchor_test", "keel_global_anchor_test")
    users = ("keel_ea_test", "keel_witness_test", "keel_account_anchor_test", "keel_global_anchor_test")
    return {name: f"postgres://{user}:secret@127.0.0.1:5432/{db}?sslmode=disable"
            for name, user, db in zip(names, users, dbs)}


class DatabaseURLPolicyTests(unittest.TestCase):
    def test_accepts_four_distinct_loopback_test_databases(self):
        module.validate(good_urls())

    def test_rejects_host_query_override(self):
        values = good_urls()
        values[module.NAMES[0]] += "&host=attacker.example"
        with self.assertRaises(ValueError):
            module.validate(values)

    def test_rejects_hostaddr_and_service_overrides(self):
        for override in ("hostaddr=203.0.113.10", "service=prod", "options=-csearch_path=public"):
            values = good_urls()
            values[module.NAMES[0]] += "&" + override
            with self.subTest(override=override), self.assertRaises(ValueError):
                module.validate(values)

    def test_rejects_duplicate_sslmode(self):
        values = good_urls()
        values[module.NAMES[0]] += "&sslmode=verify-full"
        with self.assertRaises(ValueError):
            module.validate(values)

    def test_rejects_non_loopback_and_invalid_port(self):
        for replacement in ("attacker.example", "127.0.0.1:99999"):
            values = good_urls()
            values[module.NAMES[0]] = values[module.NAMES[0]].replace("127.0.0.1", replacement)
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                module.validate(values)

    def test_rejects_duplicate_database_or_runtime_identity(self):
        values = good_urls()
        values[module.NAMES[1]] = values[module.NAMES[0]].replace("keel_ea_test", "keel_ea_test")
        with self.assertRaises(ValueError):
            module.validate(values)

    def test_rejects_malformed_query_and_control_characters(self):
        values = good_urls()
        values[module.NAMES[0]] += "&broken"
        with self.assertRaises(ValueError):
            module.validate(values)
        values = good_urls()
        values[module.NAMES[0]] += "\n"
        with self.assertRaises(ValueError):
            module.validate(values)


if __name__ == "__main__":
    unittest.main(verbosity=2)
