"""Integration and security tests for the local FastAPI Hardware Intelligence Studio UI."""

from __future__ import annotations

import json
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient

from hwqa.config import ElevationPolicy, LLMConfig, RuntimeConfig
from hwqa.web.server import create_app

PROFILES = ROOT / "tests" / "fixtures" / "profiles"


class TestWebStudioUI(unittest.TestCase):
    def setUp(self) -> None:
        cfg = RuntimeConfig(
            snapshot_dir=PROFILES / "thinkpad_dual_sodimm",
            elevation_policy=ElevationPolicy.AUTO,
            llm=LLMConfig(provider="mock"),
        )
        self.app = create_app(initial_config=cfg, profiles_dir=PROFILES)
        self.client = TestClient(self.app)
        html_resp = self.client.get("/")
        self.assertEqual(html_resp.status_code, 200)
        self.assertIn("X-Content-Type-Options", html_resp.headers)
        self.assertEqual(html_resp.headers["X-Frame-Options"], "DENY")
        m = re.search(r'<meta name="hwqa-csrf" content="([0-9a-f]+)">', html_resp.text)
        assert m is not None
        self.csrf = m.group(1)
        self.assertNotIn(" style=", html_resp.text)

    def test_static_assets_served_and_csrf_enforced(self) -> None:
        css = self.client.get("/static/styles.css")
        js = self.client.get("/static/app.js")
        self.assertEqual(css.status_code, 200)
        self.assertEqual(js.status_code, 200)

        # Missing CSRF token rejected
        bad = self.client.post("/api/chat", json={"message": "How much RAM?"})
        self.assertEqual(bad.status_code, 403)

        # Foreign Origin rejected even with token
        foreign = self.client.post(
            "/api/chat",
            headers={"X-HWQA-Token": self.csrf, "Origin": "https://evil.example"},
            json={"message": "How much RAM?"},
        )
        self.assertEqual(foreign.status_code, 403)

    def test_inspect_chat_and_profile_switching(self) -> None:
        insp = self.client.get("/api/inspect")
        self.assertEqual(insp.status_code, 200)
        data = insp.json()
        self.assertEqual(data["profile"], "thinkpad_dual_sodimm")
        self.assertEqual(
            data["snapshot"]["inspect_memory_topology"]["structured_data"]["upgradability"],
            "upgradable",
        )

        chat = self.client.post(
            "/api/chat",
            headers={"X-HWQA-Token": self.csrf},
            json={"message": "Can I add more RAM, and how much?"},
        )
        self.assertEqual(chat.status_code, 200)
        cjson = chat.json()
        self.assertTrue(cjson["verification_passed"])
        self.assertIn("32 GiB", cjson["answer"])

        # Profile path traversal blocked
        bad_prof = self.client.post(
            "/api/config",
            headers={"X-HWQA-Token": self.csrf},
            json={"profile": "../../etc"},
        )
        self.assertEqual(bad_prof.status_code, 400)

        # Valid profile switch to soldered ultrabook
        sw = self.client.post(
            "/api/config",
            headers={"X-HWQA-Token": self.csrf},
            json={"profile": "ultrabook_soldered_lpddr5"},
        )
        self.assertEqual(sw.status_code, 200)
        insp2 = self.client.get("/api/inspect").json()
        self.assertEqual(
            insp2["snapshot"]["inspect_memory_topology"]["structured_data"]["upgradability"],
            "soldered_not_upgradable",
        )

    def test_api_key_never_leaked_in_state_and_eval_passes(self) -> None:
        secret = "AIzaSySecretUnitTestKeyShouldNeverBeEchoed12"
        res = self.client.post(
            "/api/config",
            headers={"X-HWQA-Token": self.csrf},
            json={
                "provider": "gemini",
                "allow_remote": True,
                "api_key": secret,
            },
        )
        self.assertEqual(res.status_code, 200)
        state = self.client.get("/api/state")
        self.assertEqual(state.status_code, 200)
        raw_text = json.dumps(state.json())
        self.assertNotIn(secret, raw_text)
        self.assertTrue(state.json()["api_key_configured"])
        self.assertEqual(state.json()["privacy_mode"], "remote_redacted")

        ev = self.client.post("/api/eval", headers={"X-HWQA-Token": self.csrf})
        self.assertEqual(ev.status_code, 200)
        ev_json = ev.json()
        self.assertEqual(ev_json["passed"], ev_json["total"])

    def test_live_telemetry_endpoint_and_local_analyzer_provider(self) -> None:
        live = self.client.get("/api/live")
        self.assertEqual(live.status_code, 200)
        ldata = live.json()
        self.assertIn("memory", ldata)
        self.assertIn("cpu", ldata)
        self.assertIn("power_thermal", ldata)

        sw = self.client.post(
            "/api/config",
            headers={"X-HWQA-Token": self.csrf},
            json={"provider": "local_analyzer"},
        )
        self.assertEqual(sw.status_code, 200)
        self.assertEqual(sw.json()["state"]["provider"], "local_analyzer")

        chat = self.client.post(
            "/api/chat",
            headers={"X-HWQA-Token": self.csrf},
            json={"message": "Give me a full overview of my machine"},
        )
        self.assertEqual(chat.status_code, 200)
        self.assertTrue(chat.json()["verification_passed"])

        live_eval = self.client.post("/api/eval/live", headers={"X-HWQA-Token": self.csrf})
        self.assertEqual(live_eval.status_code, 200)
        le_json = live_eval.json()
        if le_json["supported"]:
            self.assertEqual(le_json["passed"], le_json["total"], msg=json.dumps(le_json))

    def test_vercel_entrypoint_and_same_origin_deployment_checks(self) -> None:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import app as vercel_entry

        self.assertIsNotNone(vercel_entry.app)

        # Same-origin cloud deployment host is accepted while foreign Origin remains blocked.
        ok_same_origin = self.client.post(
            "/api/config",
            headers={
                "X-HWQA-Token": self.csrf,
                "Origin": "https://linux-demo.vercel.app",
                "X-Forwarded-Host": "linux-demo.vercel.app",
            },
            json={"show_citations": False},
        )
        self.assertEqual(ok_same_origin.status_code, 200)

        with patch.dict(os.environ, {"VERCEL": "1", "VERCEL_DEPLOYMENT_ID": "dpl_test123"}):
            app_a = create_app(profiles_dir=PROFILES)
            app_b = create_app(profiles_dir=PROFILES)
            self.assertEqual(app_a.state.studio.csrf_token, app_b.state.studio.csrf_token)
            state_a = TestClient(app_a).get("/api/state").json()
            self.assertTrue(state_a["is_cloud_hosted"])
            self.assertEqual(state_a["active_profile"], "thinkpad_dual_sodimm")


if __name__ == "__main__":
    unittest.main()
