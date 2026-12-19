import tempfile
import textwrap
import unittest
from pathlib import Path

from nightwatch.config import NotAllowed, host_in_scope, ip_probe_allowed, load_config, require_allowed

BASE = textwrap.dedent(
    """
    [scanner]
    contact = "scan@example.org"
    user_agent = "nightwatch-test (contact: scan@example.org)"
    """
)


def cfg_from(text: str):
    d = tempfile.mkdtemp()
    p = Path(d) / "c.toml"
    p.write_text(BASE + textwrap.dedent(text))
    return load_config(p)


GOOD = """
[[allowlist]]
domain = "allowed.example"
granted_by = "Owner"
granted_on = "2026-12-12"
contact = "o@allowed.example"
reference = "own domain"
ip_ranges = ["192.0.2.0/24"]
"""


class AllowlistTest(unittest.TestCase):
    def test_listed_domain_passes(self):
        c = require_allowed(cfg_from(GOOD), "Allowed.Example.")
        self.assertEqual(c.domain, "allowed.example")

    def test_unlisted_domain_refused(self):
        with self.assertRaises(NotAllowed):
            require_allowed(cfg_from(GOOD), "other.example")

    def test_subdomain_not_accepted_as_input(self):
        with self.assertRaises(NotAllowed):
            require_allowed(cfg_from(GOOD), "www.allowed.example")

    def test_lookalike_refused(self):
        for d in ("allowed.example.evil.com", "notallowed.example", "https://allowed.example"):
            with self.assertRaises(NotAllowed):
                require_allowed(cfg_from(GOOD), d)

    def test_empty_allowlist_refuses_everything(self):
        with self.assertRaises(NotAllowed):
            require_allowed(cfg_from(""), "allowed.example")

    def test_entry_without_consent_reference_rejected(self):
        with self.assertRaises(ValueError):
            cfg_from(GOOD.replace('reference = "own domain"', ""))

    def test_user_agent_must_carry_contact(self):
        d = tempfile.mkdtemp()
        p = Path(d) / "c.toml"
        p.write_text('[scanner]\ncontact = "a@b.c"\nuser_agent = "x"\n')
        with self.assertRaises(ValueError):
            load_config(p)

    def test_host_scope(self):
        c = require_allowed(cfg_from(GOOD), "allowed.example")
        self.assertTrue(host_in_scope(c, "mail.allowed.example"))
        self.assertTrue(host_in_scope(c, "192.0.2.10"))
        self.assertFalse(host_in_scope(c, "allowed.example.evil.com"))
        self.assertFalse(host_in_scope(c, "xallowed.example"))
        self.assertFalse(host_in_scope(c, "198.51.100.1"))

    def test_private_ips_not_probed_unless_consented(self):
        c = require_allowed(cfg_from(GOOD), "allowed.example")
        for ip in ("192.168.1.3", "10.0.0.1", "100.77.182.73", "127.0.0.1", "fd00::1"):
            self.assertFalse(ip_probe_allowed(c, ip), ip)
        self.assertTrue(ip_probe_allowed(c, "84.179.109.159"))
        c.ip_ranges = ["10.0.0.0/30"]
        self.assertTrue(ip_probe_allowed(c, "10.0.0.1"))


if __name__ == "__main__":
    unittest.main()
