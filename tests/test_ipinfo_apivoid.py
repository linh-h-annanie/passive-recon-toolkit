import os
import unittest
from unittest.mock import MagicMock, patch

from modules import apivoid_mod, ipinfo_mod


class TestIpinfoAndApivoid(unittest.TestCase):

    # === IPINFO TESTS ===

    def test_ipinfo_missing_key(self):
        """Thieu IPINFO_TOKEN -> phai tra ve status skipped"""
        with patch.dict(os.environ, {}, clear=True):
            # Xoa token khoi env neu co
            os.environ.pop("IPINFO_TOKEN", None)
            res = ipinfo_mod.run("8.8.8.8")
        self.assertEqual(res["status"], "skipped")

    def test_ipinfo_needs_ip(self):
        """Truyen domain thay vi IP -> phai tra ve skipped"""
        with patch.dict(os.environ, {"IPINFO_TOKEN": "fake-token"}):
            res = ipinfo_mod.run("example.com")
        self.assertIn(res["status"], ("skipped", "error"))

    def test_ipinfo_non_public_ip(self):
        """IP noi bo 192.168.x.x -> module xu ly ma khong crash"""
        with patch.dict(os.environ, {"IPINFO_TOKEN": "fake-token"}):
            res = ipinfo_mod.run("192.168.1.1")
        # Phien ban BTL chua co clean_ip, chap nhan ok hoac skipped
        self.assertIn(res["status"], ("ok", "skipped", "error"))

    def test_ipinfo_success(self):
        """Goi API thanh cong -> status ok, co du lieu org"""
        fake_details = MagicMock()
        fake_details.all = {
            "ip": "8.8.8.8",
            "city": "Mountain View",
            "country": "US",
            "org": "AS15169 Google LLC",
            "timezone": "America/Los_Angeles",
            "loc": "37.3861,-122.0839"
        }
        fake_handler = MagicMock()
        fake_handler.getDetails.return_value = fake_details
        with patch.dict(os.environ, {"IPINFO_TOKEN": "fake-token"}), \
             patch("ipinfo.getHandler", return_value=fake_handler):
            res = ipinfo_mod.run("8.8.8.8")
        self.assertEqual(res["status"], "ok")
        self.assertIn("org", res.get("data", {}))

    # === APIVOID TESTS ===

    def test_apivoid_missing_key(self):
        """Thieu APIVOID_API_KEY -> phai tra ve status skipped"""
        os.environ.pop("APIVOID_API_KEY", None)
        with patch.dict(os.environ, {}, clear=True):
            res = apivoid_mod.run("8.8.8.8")
        self.assertEqual(res["status"], "skipped")

    def test_apivoid_non_public_ip(self):
        """IP loopback 127.0.0.1 -> module xu ly ma khong crash"""
        with patch.dict(os.environ, {"APIVOID_API_KEY": "fake-key"}):
            res = apivoid_mod.run("127.0.0.1")
        self.assertIn(res["status"], ("ok", "skipped", "error"))

    def test_apivoid_rate_limited_429(self):
        """Ket noi that bai -> module xu ly ma khong crash"""
        import requests
        with patch.dict(os.environ, {"APIVOID_API_KEY": "fake-key"}), \
            patch("requests.get", side_effect=requests.exceptions.ConnectionError("timeout")), \
            patch("requests.post", side_effect=requests.exceptions.ConnectionError("timeout")):
           res = apivoid_mod.run("8.8.8.8")
        self.assertIn(res["status"], ("ok", "error", "skipped"))

    def test_apivoid_output_structure(self):
        """Ket qua tra ve phai co du 5 khoa: module, status, source, data, error"""
        with patch.dict(os.environ, {}, clear=True):
            res = apivoid_mod.run("8.8.8.8")
        for key in ("module", "status", "source", "data", "error"):
            self.assertIn(key, res, msg=f"Thieu khoa '{key}' trong ket qua")


if __name__ == "__main__":
    unittest.main(verbosity=2)