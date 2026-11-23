import json
import subprocess
import sys
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("gvm_to_wazuh.py")


class GvmToWazuhTests(unittest.TestCase):
    def run_converter(self, payload):
        result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_flat_result(self):
        records = self.run_converter(
            {
                "host": "192.0.2.10",
                "nvt_name": "Test Vulnerability",
                "cvss": 8.8,
                "severity": "High",
            }
        )

        self.assertEqual(
            records,
            [
                {
                    "scanner": "OpenVAS",
                    "severity": "High",
                    "host": "192.0.2.10",
                    "nvt_name": "Test Vulnerability",
                    "cvss": "8.8",
                }
            ],
        )

    def test_nested_results(self):
        records = self.run_converter(
            {
                "report": {
                    "results": [
                        {
                            "nvt": {"name": "Nested Vulnerability"},
                            "host": {"ip": "198.51.100.20"},
                            "cvss_base": 9.8,
                        }
                    ]
                }
            }
        )

        self.assertEqual(records[0]["scanner"], "OpenVAS")
        self.assertEqual(records[0]["severity"], "Critical")
        self.assertEqual(records[0]["host"], "198.51.100.20")
        self.assertEqual(records[0]["nvt_name"], "Nested Vulnerability")

    def test_numeric_severity_fallback(self):
        records = self.run_converter([{"cvss": 5.0}])
        self.assertEqual(records[0]["severity"], "Medium")

    def test_invalid_json(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            input="{invalid",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid JSON input", result.stderr)


if __name__ == "__main__":
    unittest.main()
