import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from packet_factory import build_ka1_request, build_ka2_request, build_login_request, build_logout_request


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class InstalledPluginTests(unittest.TestCase):
    def cli(self, *arguments):
        result = subprocess.run(
            [sys.executable, "-m", "protolab.cli", *arguments],
            cwd=self.directory, check=True, capture_output=True, text=True, timeout=10,
        )
        return json.loads(result.stdout)

    def action(self, request_id, action, **arguments):
        command = self.directory / "command.json"
        command.write_text(json.dumps({"id": request_id, "action": action, "arguments": arguments}))
        result = self.cli("call", "--instance", "instance.json", "--input", "command.json")
        self.assertEqual(result["state"], "completed")
        return result["value"]

    def stop_process(self, process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def test_installed_wheel_discovers_runs_and_seals(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("run.toml", "accounts.json"):
            shutil.copyfile(EXAMPLES / name, self.directory / name)

        matches = [row for row in self.cli("protocols", "list", "--json")["protocols"]
                   if row["id"] == "drcom-d520"]
        entry, = matches
        self.assertEqual(entry["package"], "protolab-drcom-d520")

        with (self.directory / "server.log").open("w+") as log:
            process = subprocess.Popen(
                [sys.executable, "-m", "protolab.cli", "serve", "--config", "run.toml"],
                cwd=self.directory, stdout=log, stderr=log,
            )
            self.addCleanup(self.stop_process, process)
            ready = self.directory / "instance.json"
            deadline = time.monotonic() + 8
            while not ready.exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    log.seek(0)
                    self.fail(f"Host did not become ready: {log.read()}")
                time.sleep(0.02)
            endpoint = tuple(json.loads(ready.read_text())["endpoint"])

        self.assertEqual(endpoint[0], "127.0.0.1")
        settings = json.loads((self.directory / "accounts.json").read_text())
        account, = settings["accounts"]
        username, password = account["username"], account["password"]

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.settimeout(3)
            peer.connect(endpoint)

            def exchange(payload):
                peer.send(payload)
                return peer.recv(1024)

            challenge = exchange(b"\x01\x02" + bytes(18))
            self.assertEqual(challenge[0], 2)
            salt = challenge[4:8]
            refused = exchange(build_login_request(salt=salt, password="incorrect-fixture-password"))
            self.assertEqual(refused[0], 5)
            login = exchange(build_login_request(salt=salt, username=username, password=password))
            self.assertEqual(login[0], 4)
            auth_info = login[23:39]

            ka1 = build_ka1_request(salt, password, auth_info)
            ordinary = exchange(ka1)
            self.assertEqual(ordinary[0], 7)
            ka2 = build_ka2_request(0, 1, bytes(4), account["expected_ipv4"], bytes.fromhex("0f27"))
            self.assertEqual(exchange(ka2)[0], 7)

            target, = self.action("target", "status")["targets"]
            self.assertTrue(target["ready"])
            generation = target["generation"]
            self.action("repeat", "keepalive_fixture", generation=generation,
                        revision=target["revision"], order="send")
            self.assertEqual(peer.recv(1024), ordinary)

            rule = self.action("drop", "drop_next_keepalive", generation=generation)
            self.assertTrue(rule["armed"])
            peer.settimeout(0.3)
            with self.assertRaises(TimeoutError):
                exchange(ka1)
            peer.settimeout(3)
            self.assertEqual(exchange(ka1)[0], 7)

            logout = build_logout_request(username, password, salt,
                                          bytes.fromhex(account["expected_mac"].replace(":", "")),
                                          auth_info)
            self.assertEqual(exchange(logout)[0], 4)
            self.assertEqual(self.action("after-logout", "status")["sessions"], 0)

        self.cli("stop", "--instance", "instance.json")
        self.assertEqual(process.wait(timeout=8), 0)
        archive = self.cli("trace", "verify", "d520.pcapng")
        self.assertTrue(archive["complete"])
        self.assertEqual(archive["packets"], 16)
