import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

from audit.core import MAX_INPUT, connection_spec, context, effective, nmap
from audit.__main__ import collect

CTX = {"target": "server.lab.example.com", "user": "auditor", "client_host": "controller.lab.example.com",
       "client_address": "192.0.2.10", "server_address": "192.0.2.20", "server_port": 22}
CLOSED = b"passwordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\n"


def xml(methods=(), output="", state="open", script=True):
    items = "".join("<elem>" + method + "</elem>" for method in methods)
    element = ('<script id="ssh-auth-methods" output="' + output + '"><table key="Supported authentication methods">'
               + items + '</table></script>') if script else ""
    return ('<nmaprun><host><address addr="192.0.2.20" addrtype="ipv4"/><ports>'
            '<port protocol="tcp" portid="22"><state state="' + state + '"/>' + element
            + '</port></ports></host></nmaprun>').encode()


class ContextTests(unittest.TestCase):
    def test_valid_and_argv_spec(self):
        self.assertEqual(context(CTX), CTX)
        self.assertEqual(connection_spec(CTX), "user=auditor,host=controller.lab.example.com,addr=192.0.2.10,laddr=192.0.2.20,lport=22")

    def test_injection_and_missing_context_refused(self):
        for changes in ({"user": "root,addr=127.0.0.1"}, {"target": "-option"}, {"target": "bad..example.com"},
                        {"client_address": "192.0.2.10,host=evil"}, {"server_address": "0.0.0.0"},
                        {"client_address": "ff02::1"}, {"client_address": "fe80::1%eth0"},
                        {"server_port": True}, {"server_port": 65536}, {"server_address": 1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                context(CTX | changes)
        for value in ({}, [], CTX | {"extra": "x"}):
            with self.assertRaises(ValueError):
                context(value)

    def test_ipv6_context(self):
        self.assertIn("addr=2001:db8::1", connection_spec(CTX | {"client_address": "2001:db8::1"}))


class EffectiveTests(unittest.TestCase):
    def test_disabled_is_narrow_statement_not_secure(self):
        report = effective(CLOSED, CTX)
        self.assertEqual(report["status"], "password_directives_disabled")
        self.assertEqual(report["provenance"], "imported_not_attested")
        self.assertTrue(report["limitations"])

    def test_password_enabled(self):
        report = effective(CLOSED.replace(b"passwordauthentication no", b"passwordauthentication yes"), CTX)
        self.assertEqual(report["status"], "review_required")
        self.assertIn("password_directive_enabled", report["observations"])

    def test_keyboard_interactive_is_not_automatically_weak(self):
        report = effective(b"passwordauthentication no\nkbdinteractiveauthentication yes\nauthenticationmethods publickey,keyboard-interactive:pam\n", CTX)
        self.assertEqual(report["status"], "review_required")
        self.assertIn("may_be_mfa", report["observations"][0])
        self.assertEqual(report["directives"]["authenticationmethods"], "publickey,keyboard-interactive:pam")

    def test_missing_is_inconclusive_even_if_other_directive_disabled(self):
        for raw in (b"", b"port 22\n", b"passwordauthentication no\n"):
            with self.subTest(raw=raw):
                self.assertEqual(effective(raw, CTX)["status"], "inconclusive")

    def test_partial_positive_evidence_still_requires_review(self):
        report = effective(b"passwordauthentication yes\n", CTX)
        self.assertEqual(report["status"], "review_required")
        self.assertEqual(report["missing"], ["kbdinteractiveauthentication"])

    def test_malformed_duplicate_and_oversize(self):
        for raw in (b"passwordauthentication maybe\n", CLOSED + b"passwordauthentication yes\n",
                    b"passwordauthentication\n", b"\xff", b"x" * (MAX_INPUT + 1)):
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                effective(raw, CTX)

    def test_output_filters_unrelated_sensitive_fields(self):
        report = effective(CLOSED + b"authorizedkeyscommand /private/command\nbanner /private/banner\n", CTX)
        serialized = json.dumps(report)
        self.assertNotIn("/private/", serialized)


class XMLTests(unittest.TestCase):
    def test_structured_password_method(self):
        report = nmap(xml(("publickey", "password")))
        self.assertEqual(report["status"], "review_required")
        self.assertEqual(report["observations"][0]["password_related_methods"], ["password"])

    def test_keyboard_method_flagged_for_review(self):
        self.assertEqual(nmap(xml(("keyboard-interactive",)))["status"], "review_required")

    def test_empty_publickey_closed_and_missing_script_are_inconclusive(self):
        for raw in (b"<nmaprun/>", xml(), xml(("publickey",)), xml(("password",), state="closed"), xml(script=False)):
            with self.subTest(raw=raw):
                self.assertEqual(nmap(raw)["status"], "inconclusive")

    def test_free_text_does_not_produce_false_positive(self):
        report = nmap(xml(("publickey",), output="password authentication is not enabled"))
        self.assertEqual(report["status"], "inconclusive")
        self.assertEqual(report["observations"][0]["methods"], ["publickey"])

    def test_xml_invalid_and_entity_input_refused(self):
        for raw in (b"<oops/>", b"<nmaprun>", b'<!DOCTYPE nmaprun SYSTEM "file:///private"><nmaprun/>',
                    b'<!DOCTYPE nmaprun [<!ENTITY x "hello">]><nmaprun>&x;</nmaprun>',
                    "<nmaprun/>".encode("utf-16"), b"x" * (MAX_INPUT + 1)):
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                nmap(raw)

    def test_nmap_bare_doctype_is_supported(self):
        self.assertEqual(nmap(b"<!DOCTYPE nmaprun>" + xml(("password",)))["status"], "review_required")

    def test_invalid_addresses_ports_and_mac_first(self):
        for raw in (xml().replace(b"192.0.2.20", b"invalid"), xml().replace(b'portid="22"', b'portid="0"')):
            with self.assertRaises(ValueError):
                nmap(raw)
        raw = xml(("password",)).replace(b"<address", b'<address addr="00:00:00:00:00:00" addrtype="mac"/><address', 1)
        self.assertEqual(nmap(raw)["observations"][0]["address"], "192.0.2.20")


class CollectTests(unittest.TestCase):
    def test_confirmation_precedes_subprocess(self):
        runner = Mock()
        with self.assertRaises(ValueError):
            collect("/does/not/exist", CTX, "", runner)
        runner.assert_not_called()

    def test_fixed_binary_argv_context_and_readonly_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sshd_config"
            path.write_text("fixture")
            runner = Mock(return_value=subprocess.CompletedProcess([], 0, CLOSED, b""))
            report = collect(str(path), CTX, "COLLECT-" + CTX["target"], runner)
            argv = runner.call_args.args[0]
            self.assertEqual(argv, ["/usr/sbin/sshd", "-T", "-f", str(path), "-C", connection_spec(CTX)])
            self.assertNotIn("shell", runner.call_args.kwargs)
            self.assertEqual(report["provenance"], "local_sshd_T_with_supplied_context")

    def test_collection_failure_and_timeout_are_not_clean_results(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sshd_config"
            path.write_text("fixture")
            runner = Mock(return_value=subprocess.CompletedProcess([], 1, b"", b"private path"))
            with self.assertRaises(ValueError) as error:
                collect(str(path), CTX, "COLLECT-" + CTX["target"], runner)
            self.assertNotIn("private path", str(error.exception))
            runner.side_effect = subprocess.TimeoutExpired("sshd", 10)
            with self.assertRaises(subprocess.TimeoutExpired):
                collect(str(path), CTX, "COLLECT-" + CTX["target"], runner)


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "audit", *args], capture_output=True, timeout=5)

    def test_exit_codes_and_sanitized_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ctx = root / "ctx.json"
            ctx.write_text(json.dumps(CTX))
            data = root / "effective.txt"
            data.write_bytes(CLOSED)
            self.assertEqual(self.run_cli("effective", "--context", str(ctx), "--input", str(data)).returncode, 0)
            data.write_bytes(b"passwordauthentication yes\n")
            self.assertEqual(self.run_cli("effective", "--context", str(ctx), "--input", str(data)).returncode, 1)
            result = self.run_cli("collect", "--context", str(ctx), "--config", "/private/path")
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b"/private/path", result.stderr)


@unittest.skipUnless(Path("/usr/sbin/sshd").is_file() and shutil.which("ssh-keygen"), "native OpenSSH not installed")
class NativeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root / "hostkey"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
                       check=True, capture_output=True, timeout=10)
        self.config = self.root / "sshd_config"
        self.base = (f"HostKey {self.key}\nUsePAM no\nPasswordAuthentication no\n"
                     "KbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitRootLogin no\n")

    def audit(self, ctx):
        return collect(str(self.config), ctx, "COLLECT-" + ctx["target"])

    def test_real_sshd_match_user_and_source(self):
        self.config.write_text(self.base + "Match User legacy Address 192.0.2.0/24\n PasswordAuthentication yes\n")
        self.assertEqual(self.audit(CTX)["status"], "password_directives_disabled")
        self.assertEqual(self.audit(CTX | {"user": "legacy"})["status"], "review_required")
        self.assertEqual(self.audit(CTX | {"user": "legacy", "client_address": "198.51.100.10"})["status"], "password_directives_disabled")

    def test_real_sshd_localport_context(self):
        self.config.write_text(self.base + "Match LocalPort 2222\n KbdInteractiveAuthentication yes\n")
        self.assertEqual(self.audit(CTX)["status"], "password_directives_disabled")
        self.assertEqual(self.audit(CTX | {"server_port": 2222})["status"], "review_required")

    def test_real_include_precedence(self):
        dropin = self.root / "first.conf"
        dropin.write_text("PasswordAuthentication yes\n")
        self.config.write_text(f"Include {dropin}\n" + self.base)
        self.assertEqual(self.audit(CTX)["status"], "review_required")

    def test_real_invalid_config_is_failure_not_inconclusive(self):
        self.config.write_text(self.base + "NotARealDirective yes\n")
        with self.assertRaises(ValueError):
            self.audit(CTX)


if __name__ == "__main__":
    unittest.main()
