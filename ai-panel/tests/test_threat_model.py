import sys, unittest, types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
# The local unit suite exercises deterministic helpers without requiring the
# container image's Flask dependency to be installed on the host.
if "flask" not in sys.modules:
    class Blueprint:
        def __init__(self, *args, **kwargs): pass
        def route(self, *args, **kwargs): return lambda f: f
        get = post = route
    flask = types.ModuleType("flask")
    flask.Blueprint = Blueprint
    flask.current_app = None
    flask.jsonify = lambda *args, **kwargs: None
    flask.request = None
    flask.Response = object
    sys.modules["flask"] = flask
from threat_model import risk, RULES, redact


class ThreatModelUnitTests(unittest.TestCase):
    def test_risk_boundaries(self):
        self.assertEqual(risk(1, 5), (5, "Low"))
        self.assertEqual(risk(2, 3), (6, "Medium"))
        self.assertEqual(risk(3, 4), (12, "High"))
        self.assertEqual(risk(4, 5), (20, "Critical"))

    def test_verified_ssrf_mapping(self):
        self.assertEqual(RULES["TM-02"], ["100110", "100111", "100170"])
        self.assertEqual(RULES["TM-11"], [])

    def test_sensitive_values_are_redacted(self):
        value = redact("api_key=abc123 token: secret-value password=pass")
        self.assertNotIn("abc123", value)
        self.assertNotIn("secret-value", value)
        self.assertNotIn("password=pass", value)


if __name__ == "__main__":
    unittest.main()
