"""Offline tests for the Hysteria 2 installer and client tools."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, call
from urllib.parse import urlsplit, parse_qs, unquote

import hy2 as h

HOST = "vpn.example.org"


class SetupTest(unittest.TestCase):
    def test_domain(self):
        self.assertEqual(h.valid_domain("VPN.Example.org."), HOST)
        for value in ("localhost", "https://vpn.test", "abc.com:90", "127.0.0.1",
                      "a.b/?q", "a..b", "-invalid.org", "*.test", "bad\nx.org"):
            with self.assertRaises((SystemExit, UnicodeError)):
                h.valid_domain(value)

    @patch("hy2.out")
    def test_dns(self, out):
        local = '[{"addr_info":[{"local":"192.0.2.1","scope":"global"}]}]'
        a = '{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"}]}'
        out.side_effect = [local, a, '{"Status":0}']
        h.dns_check(HOST)
        for aaaa in ('{"Status":0,"Answer":[{"type":28,"data":"2001:db8::1"}]}',
                     '{"Status":2}'):
            out.side_effect = [local, a, aaaa]
            with self.assertRaises(SystemExit):
                h.dns_check(HOST)

    def test_new_restore(self):
        config = h.make_config(HOST, "mail@example.org", 443)
        pair = h.passwords(config)
        self.assertEqual([len(s) for s in pair], [64, 48])
        self.assertNotEqual(pair, h.passwords(h.make_config(HOST, "mail@example.org", 443)))
        clone = h.make_config(HOST, "new@example.org", 443, pair)
        self.assertEqual(h.uri(config, "test"), h.uri(clone, "test"))
        self.assertNotIn("insecure", h.uri(config, "test"))

    def test_old_yaml_and_escaping(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "config.yaml"
            f.write_text('listen: :8443\nacme:\n  domains: [vpn.example.org]\n'
                         'auth: {type: password, password: "A:b+/@"}\n'
                         'obfs: {type: salamander, salamander: {password: "a&= b#"}}\n')
            url = urlsplit(h.uri(h.load_config(f), "Test VPN 🔒"))
            self.assertEqual(url.hostname, HOST)
            self.assertEqual(url.port, 8443)
            self.assertEqual(unquote(url.username), "A:b+/@")
            self.assertEqual(unquote(url.fragment), "Test VPN 🔒")
            self.assertEqual(parse_qs(url.query), {"obfs": ["salamander"],
                             "obfs-password": ["a&= b#"], "sni": [HOST]})

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "existing"
            h.create(path, b"saved", 0o600)
            with self.assertRaises(FileExistsError):
                h.create(path, b"replacement", 0o600)
            self.assertEqual(path.read_bytes(), b"saved")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    @patch("hy2.run")
    @patch("hy2.os.geteuid", return_value=1000, create=True)
    def test_generic_key_comment(self, _, run):
        with tempfile.TemporaryDirectory() as d, patch.dict(h.os.environ, {}, clear=True):
            key = Path(d) / "key"
            with patch.object(h.sys, "argv", ["hy2.py", "keygen", "--file", str(key)]):
                h.main()
                run.assert_called_once_with("ssh-keygen", "-t", "ed25519", "-a", "64",
                                            "-C", "hy2-setup", "-f", key)
                key.with_suffix(".pub").touch()
                with self.assertRaises(SystemExit):
                    h.main()
                self.assertEqual(run.call_count, 1)

    @patch("hy2.out")
    @patch("hy2.run")
    def test_ufw(self, run, out):
        for port in (22, 2222):
            run.reset_mock()
            out.side_effect = [f"port {port}", f'LISTEN 0 128 *:{port} *:* users:(("sshd",pid=1))',
                               "Status: inactive", "Added user rules:",
                               "Status: active\nDefault: deny (incoming)"]
            h.configure_ufw(443, port)
            run.assert_has_calls([call("ufw", "allow", f"{port}/tcp"),
                                  call("ufw", "allow", "80/tcp"),
                                  call("ufw", "allow", "443/udp"),
                                  call("ufw", "default", "deny", "incoming"),
                                  call("ufw", "default", "allow", "outgoing"),
                                  call("ufw", "--force", "enable")])
            self.assertNotIn("reset", str(run.call_args_list))
            self.assertNotIn("443/tcp", str(run.call_args_list))

    @patch("hy2.ssh_ports", return_value={22})
    @patch("hy2.run")
    @patch("hy2.out")
    def test_active_firewall_keeps_ssh_restrictions(self, out, run, _):
        out.return_value = "Status: active\nDefault: deny (incoming)\n22/tcp ALLOW IN 192.0.2.1"
        h.configure_ufw(8443, 22)
        self.assertEqual(run.call_args_list, [call("ufw", "allow", "80/tcp"),
                                              call("ufw", "allow", "8443/udp")])

    @patch("hy2.ssh_ports", return_value={22})
    @patch("hy2.run")
    @patch("hy2.out")
    def test_saved_or_unknown_firewall(self, out, run, _):
        out.side_effect = ["Status: inactive", "Added user rules:\nufw allow from 192.0.2.1",
                           "Unexpected status"]
        for _ in range(2):
            with self.assertRaises(SystemExit):
                h.configure_ufw(443, 22)
            run.assert_not_called()

    @patch("hy2.ssh_ports", return_value={22})
    @patch("hy2.run")
    def test_bad_ssh_port(self, run, _):
        with self.assertRaises(SystemExit):
            h.configure_ufw(443, 2222)
        run.assert_not_called()

    @patch("hy2.run")
    @patch("hy2.out", return_value="passwordauthentication yes")
    def test_ssh_unsafe_policy(self, out, run):
        with self.assertRaises(SystemExit):
            h.verify_policy("admin", "192.0.2.1", "192.0.2.2", "22")

    @patch("hy2.run")
    @patch("hy2.active", side_effect=[False, True])
    @patch("hy2.session", return_value=("admin", "192.0.2.1", "192.0.2.2", "22"))
    @patch("hy2.verify_policy", side_effect=SystemExit("invalid"))
    @patch("builtins.input", return_value="LOCK")
    def test_rollback_on_validation_failure(self, _, verify, session, active, run):
        with tempfile.TemporaryDirectory() as d, patch.object(h, "DROP", Path(d)/"ssh"), \
                patch.object(h, "STATE", Path(d)/"state"), patch.object(h, "TOOL", Path(h.__file__)):
            with self.assertRaises(SystemExit):
                h.lock_ssh("test")
            self.assertFalse(h.DROP.exists())
            self.assertFalse(h.STATE.exists())
            self.assertIn("--on-active=5min", str(run.call_args_list))
            run.assert_called_with("systemctl", "reload", "ssh.service")

    @patch("hy2.run")
    @patch("hy2.active", return_value=True)
    @patch("hy2.session", return_value=("admin", "192.0.2.1", "192.0.2.2", "22"))
    @patch("hy2.verify_policy")
    def test_require_new_connection(self, verify, session, active, run):
        with tempfile.TemporaryDirectory() as d, patch.object(h, "STATE", Path(d)/"state"):
            h.STATE.write_text(h.json.dumps({"connection":"one", "user":"admin", "time":h.time.time()}))
            with self.assertRaises(SystemExit):
                h.keep_ssh("one")
            run.assert_not_called()
            h.keep_ssh("two")
            run.assert_called_with("systemctl", "stop", h.TIMER+".timer")
            self.assertFalse(h.STATE.exists())


if __name__ == "__main__":
    unittest.main()
