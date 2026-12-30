import json
import unittest
from flask import jsonify

from app import create_app


class TestCORSConfiguration(unittest.TestCase):
    """
    Dedicated automated test suite for Flask CORS configuration and error-response preservation:
    1. Allowed local development origin (http://localhost:5173).
    2. Allowed production frontend origin (https://donec-frontend-xi.vercel.app).
    3. Preflight OPTIONS request for frontend endpoints and headers.
    4. Disallowed origin rejection.
    5. Authentication failure (401) retains CORS headers.
    6. Route Not Found (404) retains CORS headers.
    7. Unhandled Server Exception (500) retains CORS headers without masking error.
    8. Credentialed wildcard safety (no wildcard origin with credentials).
    """

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True

        # Register a test endpoint that deliberately raises an unhandled exception
        @cls.app.route("/api/test-cors-500", methods=["GET"])
        def simulated_unhandled_failure():
            raise RuntimeError("Simulated unhandled database failure.")

        cls.client = cls.app.test_client()

    def test_01_allowed_origin_simple_request(self):
        """GET request from http://localhost:5173 receives Access-Control-Allow-Origin."""
        res = self.client.get("/api/health", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")

    def test_02_allowed_production_origin(self):
        """GET request from explicitly configured production origin receives Access-Control-Allow-Origin."""
        from app.config import Config

        class ExplicitProdCorsConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            RESEND_API_KEY = "re_prod_test_key_1234567890"
            RESEND_FROM_EMAIL = "noreply@mail.academixhive.example"
            CORS_ORIGINS = "https://app.academixhive.example"

        prod_app = create_app(ExplicitProdCorsConfig)

        @prod_app.route("/api/test-cors-prod-ping", methods=["GET"])
        def cors_prod_ping():
            return jsonify({"status": "ok"}), 200

        prod_client = prod_app.test_client()

        res = prod_client.get(
            "/api/test-cors-prod-ping",
            headers={"Origin": "https://app.academixhive.example"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(
            res.headers.get("Access-Control-Allow-Origin"),
            "https://app.academixhive.example",
        )

        # Unconfigured legacy origin must not be allowed implicitly
        res_unconfigured = self.client.get(
            "/api/health",
            headers={"Origin": "https://donec-frontend-xi.vercel.app"},
        )
        self.assertEqual(res_unconfigured.status_code, 200)
        self.assertIsNone(res_unconfigured.headers.get("Access-Control-Allow-Origin"))

    def test_03_preflight_options_for_schools_endpoint(self):
        """Preflight OPTIONS request for /api/schools receives valid CORS headers."""
        headers = {
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization, content-type",
        }
        res = self.client.open("/api/schools", method="OPTIONS", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        allow_methods = res.headers.get("Access-Control-Allow-Methods", "")
        for method in ["GET", "POST", "OPTIONS"]:
            self.assertIn(method, allow_methods)
        allow_headers = res.headers.get("Access-Control-Allow-Headers", "").lower()
        self.assertIn("authorization", allow_headers)

    def test_04_disallowed_origin_not_permitted(self):
        """Requests from unauthorized origins do not receive Access-Control-Allow-Origin."""
        res = self.client.get("/api/health", headers={"Origin": "http://evil-origin.example.com"})
        self.assertNotEqual(res.headers.get("Access-Control-Allow-Origin"), "http://evil-origin.example.com")
        self.assertIsNone(res.headers.get("Access-Control-Allow-Origin"))

    def test_05_disallowed_origin_preflight_rejected(self):
        """Preflight OPTIONS request from unauthorized origin does not receive allow-origin."""
        headers = {
            "Origin": "http://evil-origin.example.com",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        }
        res = self.client.open("/api/schools", method="OPTIONS", headers=headers)
        self.assertNotEqual(res.headers.get("Access-Control-Allow-Origin"), "http://evil-origin.example.com")
        self.assertIsNone(res.headers.get("Access-Control-Allow-Origin"))

    def test_06_auth_failure_401_retains_cors_headers(self):
        """401 Unauthorized response from /api/schools retains CORS headers."""
        res = self.client.get("/api/schools", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res.status_code, 401)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        data = res.get_json()
        self.assertIn("error", data)

    def test_07_not_found_404_retains_cors_headers(self):
        """404 Not Found response retains CORS headers and returns JSON error with application/json."""
        res = self.client.get("/api/nonexistent-route-path", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res.status_code, 404)
        self.assertTrue(res.headers.get("Content-Type", "").startswith("application/json"))
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        data = res.get_json()
        self.assertIn("error", data)
        self.assertIsInstance(data["error"], str)

    def test_08_unhandled_exception_500_retains_cors_headers(self):
        """500 Internal Server Error response retains CORS headers and does not mask as CORS failure."""
        res = self.client.get("/api/test-cors-500", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res.status_code, 500)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        data = res.get_json()
        self.assertIn("error", data)

    def test_09_no_wildcard_with_credentials(self):
        """Confirms that origins are explicitly defined and credentials are not enabled with wildcard."""
        origins = self.app.config.get("CORS_ORIGINS", "")
        self.assertNotIn("*", origins)
        self.assertIn("http://localhost:5173", origins)

    def test_10_http_exception_preserves_status_code_and_allow_header(self):
        """405 Method Not Allowed preserves status code, Allow header, and returns JSON error with CORS."""
        res = self.client.post("/api/health", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res.status_code, 405)
        self.assertTrue(res.headers.get("Content-Type", "").startswith("application/json"))
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        allow_header = res.headers.get("Allow", "")
        self.assertIn("GET", allow_header)
        data = res.get_json()
        self.assertIn("error", data)
        self.assertIsInstance(data["error"], str)

    def test_11_head_method_supported_in_cors_and_routes(self):
        """HEAD method is included in CORS allowed methods and responds with CORS headers."""
        headers = {
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "HEAD",
            "Access-Control-Request-Headers": "content-type",
        }
        preflight = self.client.open("/api/health", method="OPTIONS", headers=headers)
        self.assertEqual(preflight.status_code, 200)
        allow_methods = preflight.headers.get("Access-Control-Allow-Methods", "")
        self.assertIn("HEAD", allow_methods)

        head_res = self.client.head("/api/health", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(head_res.status_code, 200)
        self.assertEqual(head_res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")

    def test_12_generic_production_500_response_without_diagnostics(self):
        """Production 500 responses never expose exception details, even if debug or diagnostic flags were initially enabled."""
        from app.config import Config

        class ProdConfigWithInitialDebug(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = True
            EXPOSE_ERROR_DETAILS = True
            RESEND_API_KEY = "re_prod_test_key_1234567890"
            RESEND_FROM_EMAIL = "noreply@mail.academixhive.example"
            CORS_ORIGINS = "https://app.academixhive.example"

        prod_app = create_app(ProdConfigWithInitialDebug)
        self.assertFalse(prod_app.config["DEBUG"])
        self.assertFalse(prod_app.config["EXPOSE_ERROR_DETAILS"])

        @prod_app.route("/api/test-prod-fail", methods=["GET"])
        def prod_fail():
            raise RuntimeError("Database connection string postgres://secret_db:5432/private")

        prod_client = prod_app.test_client()
        # The production app allows the configured frontend origin
        res = prod_client.get("/api/test-prod-fail", headers={"Origin": "https://app.academixhive.example"})
        self.assertEqual(res.status_code, 500)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "https://app.academixhive.example")
        data = res.get_json()
        self.assertEqual(data, {"error": "Internal server error."})
        self.assertNotIn("details", data)
        self.assertNotIn("type", data)

        # In production, localhost requests are not allowed CORS headers
        res_local = prod_client.get("/api/test-prod-fail", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res_local.status_code, 500)
        self.assertIsNone(res_local.headers.get("Access-Control-Allow-Origin"))

    def test_13_development_diagnostics_permitted_when_debug_enabled(self):
        """In development environment with DEBUG=True, diagnostic details are included."""
        from app.config import Config

        class DevDebugConfig(Config):
            ACADEMIXHIVE_ENV = "development"
            DEBUG = True
            TESTING = False

        dev_app = create_app(DevDebugConfig)

        @dev_app.route("/api/test-dev-fail", methods=["GET"])
        def dev_fail():
            raise ValueError("Explicit developer debug check")

        dev_client = dev_app.test_client()
        res = dev_client.get("/api/test-dev-fail", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res.status_code, 500)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        data = res.get_json()
        self.assertEqual(data.get("error"), "Internal server error.")
        self.assertEqual(data.get("details"), "Explicit developer debug check")
        self.assertEqual(data.get("type"), "ValueError")

    def test_14_development_diagnostics_suppressed_when_debug_disabled(self):
        """In development environment with DEBUG=False, diagnostics are suppressed."""
        from app.config import Config

        class DevNoDebugConfig(Config):
            ACADEMIXHIVE_ENV = "development"
            DEBUG = False
            TESTING = False

        dev_app = create_app(DevNoDebugConfig)

        @dev_app.route("/api/test-dev-nodebug-fail", methods=["GET"])
        def dev_nodebug_fail():
            raise ValueError("Suppressed dev error message")

        dev_client = dev_app.test_client()
        res = dev_client.get("/api/test-dev-nodebug-fail", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res.status_code, 500)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        data = res.get_json()
        self.assertEqual(data, {"error": "Internal server error."})
        self.assertNotIn("details", data)
        self.assertNotIn("type", data)

    def test_15_cors_origins_configured_as_list(self):
        """CORS handles CORS_ORIGINS configured as a Python list of origins."""
        from app.config import Config

        class ListCorsConfig(Config):
            CORS_ORIGINS = ["http://localhost:5173", "https://custom-partner.example.com"]

        custom_app = create_app(ListCorsConfig)
        client = custom_app.test_client()
        res = client.get("/api/health", headers={"Origin": "https://custom-partner.example.com"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "https://custom-partner.example.com")

    def test_16_testing_environment_diagnostics_with_explicit_expose_flag(self):
        """In testing environment, diagnostics are only exposed when EXPOSE_ERROR_DETAILS=True."""
        from app.config import Config

        # Default testing config: EXPOSE_ERROR_DETAILS is False -> no diagnostics
        class DefaultTestingConfig(Config):
            ACADEMIXHIVE_ENV = "testing"
            TESTING = True

        default_app = create_app(DefaultTestingConfig)

        @default_app.route("/api/test-default-testing-fail", methods=["GET"])
        def default_fail():
            raise KeyError("Should not be exposed in default testing")

        def_client = default_app.test_client()
        res_def = def_client.get("/api/test-default-testing-fail", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res_def.status_code, 500)
        self.assertEqual(res_def.get_json(), {"error": "Internal server error."})

        # Explicit testing config: EXPOSE_ERROR_DETAILS is True -> diagnostics exposed
        class ExplicitTestingConfig(Config):
            ACADEMIXHIVE_ENV = "testing"
            TESTING = True
            EXPOSE_ERROR_DETAILS = True

        explicit_app = create_app(ExplicitTestingConfig)

        @explicit_app.route("/api/test-explicit-fail", methods=["GET"])
        def explicit_fail():
            raise KeyError("Explicit test error detail")

        exp_client = explicit_app.test_client()
        res_exp = exp_client.get("/api/test-explicit-fail", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res_exp.status_code, 500)
        self.assertEqual(res_exp.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        data = res_exp.get_json()
        self.assertEqual(data.get("error"), "Internal server error.")
        self.assertIn("Explicit test error detail", data.get("details", ""))
        self.assertEqual(data.get("type"), "KeyError")

    def test_17_production_environment_strictly_forbids_error_details(self):
        """Production validation strictly rejects any non-False EXPOSE_ERROR_DETAILS and create_app forces False."""
        from app.config import Config, ConfigurationError, validate_production_config

        # 1. Validation function directly rejects non-False values in production
        invalid_values = [True, "true", "True", 1, "1", "yes", None, "FALSE", 0]
        for invalid_val in invalid_values:
            class BadProdConfig(Config):
                ACADEMIXHIVE_ENV = "production"
                SECRET_KEY = "x" * 32
                JWT_SECRET_KEY = "y" * 32
                SCRATCH_CARD_HMAC_SECRET = "z" * 32
                SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
                DEBUG = False
                TESTING = False
                EXPOSE_ERROR_DETAILS = invalid_val

            with self.assertRaises(ConfigurationError) as ctx:
                validate_production_config(BadProdConfig)
            self.assertIn("EXPOSE_ERROR_DETAILS must be strictly False in production", str(ctx.exception))

        # 2. Strictly boolean False is accepted
        class GoodProdConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            EXPOSE_ERROR_DETAILS = False
            RESEND_API_KEY = "re_prod_test_key_1234567890"
            RESEND_FROM_EMAIL = "noreply@mail.academixhive.example"
            CORS_ORIGINS = "https://donec-frontend-xi.vercel.app"

        validate_production_config(GoodProdConfig)

        # 3. create_app also sanitizes EXPOSE_ERROR_DETAILS to False in production
        class ProdWithFlag(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            RESEND_API_KEY = "re_prod_test_key_1234567890"
            RESEND_FROM_EMAIL = "noreply@mail.academixhive.example"
            CORS_ORIGINS = "https://app.academixhive.example"

        prod_app = create_app(ProdWithFlag)
        self.assertFalse(prod_app.config["EXPOSE_ERROR_DETAILS"])

    def test_18_cors_origins_tuple_and_whitespace_string_parsing(self):
        """CORS handles CORS_ORIGINS as tuples and strings with surrounding whitespace."""
        from app.config import Config

        class TupleCorsConfig(Config):
            CORS_ORIGINS = ("http://localhost:5173", "https://tuple-partner.example.com")

        tuple_app = create_app(TupleCorsConfig)
        tuple_client = tuple_app.test_client()
        res = tuple_client.get("/api/health", headers={"Origin": "https://tuple-partner.example.com"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "https://tuple-partner.example.com")

        class WhitespaceCorsConfig(Config):
            CORS_ORIGINS = " http://localhost:5173 , https://whitespace-partner.example.com "

        ws_app = create_app(WhitespaceCorsConfig)
        ws_client = ws_app.test_client()
        res_ws = ws_client.get("/api/health", headers={"Origin": "https://whitespace-partner.example.com"})
        self.assertEqual(res_ws.status_code, 200)
        self.assertEqual(res_ws.headers.get("Access-Control-Allow-Origin"), "https://whitespace-partner.example.com")

    def test_19_cors_headers_present_across_all_response_types(self):
        """Explicitly validates CORS headers on success (200), 401, 404, 405, and 500 for an allowed origin."""
        origin = {"Origin": "http://localhost:5173"}

        # 1. Success (200)
        res_200 = self.client.get("/api/health", headers=origin)
        self.assertEqual(res_200.status_code, 200)
        self.assertEqual(res_200.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")

        # 2. Unauthorized (401)
        res_401 = self.client.get("/api/schools", headers=origin)
        self.assertEqual(res_401.status_code, 401)
        self.assertEqual(res_401.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")

        # 3. Not Found (404)
        res_404 = self.client.get("/api/definitely-nonexistent-endpoint", headers=origin)
        self.assertEqual(res_404.status_code, 404)
        self.assertEqual(res_404.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")

        # 4. Method Not Allowed (405)
        res_405 = self.client.post("/api/health", headers=origin)
        self.assertEqual(res_405.status_code, 405)
        self.assertEqual(res_405.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")

        # 5. Unexpected Server Error (500)
        res_500 = self.client.get("/api/test-cors-500", headers=origin)
        self.assertEqual(res_500.status_code, 500)
        self.assertEqual(res_500.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")

    def test_20_production_config_rejects_localhost_origin(self):
        """Production configuration validation strictly rejects localhost as an allowed origin."""
        from app.config import Config, ConfigurationError, validate_production_config

        class ProdLocalhostConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            CORS_ORIGINS = "http://localhost:5173"

        with self.assertRaises(ConfigurationError) as ctx:
            validate_production_config(ProdLocalhostConfig)
        self.assertIn("CORS origin 'http://localhost:5173' is not permitted in production", str(ctx.exception))

        with self.assertRaises(ConfigurationError) as ctx_app:
            create_app(ProdLocalhostConfig)
        self.assertIn("CORS origin 'http://localhost:5173' is not permitted in production", str(ctx_app.exception))

    def test_21_production_config_rejects_dev_hosts(self):
        """Production configuration validation rejects loopback and development-only domains."""
        from app.config import Config, ConfigurationError, validate_production_config

        dev_origins = [
            "http://127.0.0.1:3000",
            "http://0.0.0.0:8000",
            "http://[::1]:5173",
            "https://internal.local",
            "https://testbed.test",
            "http://mysite.localhost",
        ]

        for bad_origin in dev_origins:
            class DevHostProdConfig(Config):
                ACADEMIXHIVE_ENV = "production"
                SECRET_KEY = "x" * 32
                JWT_SECRET_KEY = "y" * 32
                SCRATCH_CARD_HMAC_SECRET = "z" * 32
                SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
                DEBUG = False
                TESTING = False
                CORS_ORIGINS = bad_origin

            with self.assertRaises(ConfigurationError) as ctx:
                validate_production_config(DevHostProdConfig)
            self.assertIn("not permitted in production", str(ctx.exception))

    def test_22_production_config_rejects_wildcard_origins(self):
        """Production configuration rejects wildcard origins (* or subdomain wildcards)."""
        from app.config import Config, ConfigurationError, validate_production_config

        for wildcard in ["*", "https://*.donec.app", "http://*"]:
            class WildcardProdConfig(Config):
                ACADEMIXHIVE_ENV = "production"
                SECRET_KEY = "x" * 32
                JWT_SECRET_KEY = "y" * 32
                SCRATCH_CARD_HMAC_SECRET = "z" * 32
                SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
                DEBUG = False
                TESTING = False
                CORS_ORIGINS = wildcard

            with self.assertRaises(ConfigurationError) as ctx:
                validate_production_config(WildcardProdConfig)
            self.assertIn(
                "is not allowed in production" if wildcard == "*" else "is not permitted in production",
                str(ctx.exception),
            )

    def test_23_production_config_rejects_missing_and_empty_cors_origins(self):
        """Production configuration validation strictly rejects missing, empty, or whitespace CORS_ORIGINS."""
        from app.config import Config, ConfigurationError, validate_production_config

        # 1. CORS_ORIGINS = None
        class NoneProdConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            CORS_ORIGINS = None

        with self.assertRaises(ConfigurationError) as ctx:
            validate_production_config(NoneProdConfig)
        self.assertIn("CORS_ORIGINS must be set in production", str(ctx.exception))

        # 2. CORS_ORIGINS = ""
        class EmptyProdConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            CORS_ORIGINS = ""

        with self.assertRaises(ConfigurationError) as ctx:
            validate_production_config(EmptyProdConfig)
        self.assertIn("CORS_ORIGINS must be non-empty in production", str(ctx.exception))

        # 3. CORS_ORIGINS = "   "
        class WhitespaceProdConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            CORS_ORIGINS = "   "

        with self.assertRaises(ConfigurationError) as ctx:
            validate_production_config(WhitespaceProdConfig)
        self.assertIn("CORS_ORIGINS must be non-empty in production", str(ctx.exception))

        # 4. CORS_ORIGINS = []
        class EmptyListProdConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            CORS_ORIGINS = []

        with self.assertRaises(ConfigurationError) as ctx:
            validate_production_config(EmptyListProdConfig)
        self.assertIn("CORS_ORIGINS must be non-empty in production", str(ctx.exception))

    def test_24_production_config_rejects_malformed_origins(self):
        """Production validation rejects origins with paths, query params, fragments, credentials, or non-http schemes."""
        from app.config import Config, ConfigurationError, validate_production_config

        malformed_cases = [
            ("https://donec-frontend-xi.vercel.app/", "origins must not include a URL path"),
            ("https://donec-frontend-xi.vercel.app/api", "origins must not include a URL path"),
            ("https://donec-frontend-xi.vercel.app?", "origins must not include query parameters"),
            ("https://donec-frontend-xi.vercel.app?query=1", "origins must not include query parameters"),
            ("https://donec-frontend-xi.vercel.app#", "origins must not include a URL fragment"),
            ("https://donec-frontend-xi.vercel.app#section", "origins must not include a URL fragment"),
            ("https://user:pass@donec-frontend-xi.vercel.app", "user credentials are not permitted"),
            ("ftp://donec-frontend-xi.vercel.app", "scheme must be 'http' or 'https'"),
            ("not-a-valid-origin", "scheme must be 'http' or 'https'"),
        ]

        for bad_origin, expected_snippet in malformed_cases:
            class MalformedProdConfig(Config):
                ACADEMIXHIVE_ENV = "production"
                SECRET_KEY = "x" * 32
                JWT_SECRET_KEY = "y" * 32
                SCRATCH_CARD_HMAC_SECRET = "z" * 32
                SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
                DEBUG = False
                TESTING = False
                CORS_ORIGINS = bad_origin

            with self.assertRaises(ConfigurationError) as ctx:
                validate_production_config(MalformedProdConfig)
            self.assertIn(expected_snippet, str(ctx.exception))

    def test_25_unsupported_cors_origins_types_raise_configuration_error(self):
        """Unsupported types for CORS_ORIGINS raise ConfigurationError rather than silently failing."""
        from app.config import ConfigurationError, parse_cors_origins

        for bad_type in [12345, True, {"origin": "https://donec.app"}]:
            with self.assertRaises(ConfigurationError) as ctx:
                parse_cors_origins(bad_type)
            self.assertIn("CORS_ORIGINS must be a comma-separated string or list/tuple/set", str(ctx.exception))

        # List containing non-string items
        with self.assertRaises(ConfigurationError) as ctx:
            parse_cors_origins(["https://donec.app", 123])
        self.assertIn("CORS_ORIGINS elements must be strings", str(ctx.exception))

    def test_26_preflight_options_comprehensive_headers(self):
        """Valid preflight OPTIONS requests return all expected CORS headers, max-age, and disallows credentials."""
        headers = {
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Authorization, Content-Type, X-Requested-With, Accept",
        }
        res = self.client.open("/api/auth/login", method="OPTIONS", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")

        allowed_methods = res.headers.get("Access-Control-Allow-Methods", "")
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]:
            self.assertIn(method, allowed_methods)

        allowed_headers = res.headers.get("Access-Control-Allow-Headers", "").lower()
        for expected_hdr in ["authorization", "content-type", "x-requested-with", "accept"]:
            self.assertIn(expected_hdr, allowed_headers)

        self.assertEqual(res.headers.get("Access-Control-Max-Age"), "86400")
        # supports_credentials=False means credentials header should NOT be "true"
        self.assertNotEqual(res.headers.get("Access-Control-Allow-Credentials"), "true")

    def test_27_disallowed_origin_receives_no_cors_headers(self):
        """Requests from arbitrary unlisted origins receive NO CORS headers on any method."""
        for method in ["GET", "POST", "OPTIONS"]:
            res = self.client.open(
                "/api/health",
                method=method,
                headers={"Origin": "https://unauthorized-attacker.example.org"},
            )
            self.assertIsNone(res.headers.get("Access-Control-Allow-Origin"))

    def test_28_cors_headers_retained_on_400_and_403_and_validation_errors(self):
        """CORS headers are retained on HTTP 400 Bad Request and HTTP 403 Forbidden responses."""
        err_app = create_app()
        err_app.config["TESTING"] = True

        @err_app.route("/api/test-400-validation", methods=["POST"])
        def simulated_bad_request():
            return jsonify({"error": "Validation failed: missing required parameter."}), 400

        @err_app.route("/api/test-403-forbidden", methods=["GET"])
        def simulated_forbidden():
            return jsonify({"error": "Forbidden: insufficient permissions."}), 403

        err_client = err_app.test_client()
        origin = {"Origin": "http://localhost:5173"}

        # Test 400 Bad Request
        res_400 = err_client.post("/api/test-400-validation", headers=origin)
        self.assertEqual(res_400.status_code, 400)
        self.assertEqual(res_400.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        self.assertEqual(res_400.get_json(), {"error": "Validation failed: missing required parameter."})

        # Test 403 Forbidden
        res_403 = err_client.get("/api/test-403-forbidden", headers=origin)
        self.assertEqual(res_403.status_code, 403)
        self.assertEqual(res_403.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        self.assertEqual(res_403.get_json(), {"error": "Forbidden: insufficient permissions."})

    def test_29_bearer_token_authentication_with_cors(self):
        """Bearer token authentication works seamlessly with CORS headers from allowed origins."""
        from flask_jwt_extended import create_access_token, jwt_required, get_jwt_identity
        from app.config import Config

        class AuthCorsConfig(Config):
            TESTING = True
            JWT_SECRET_KEY = "k" * 32

        auth_app = create_app(AuthCorsConfig)

        @auth_app.route("/api/test-cors-auth-protected", methods=["GET"])
        @jwt_required()
        def protected_endpoint():
            return jsonify({"user": get_jwt_identity()}), 200

        auth_client = auth_app.test_client()
        with auth_app.app_context():
            token = create_access_token(identity="test-cors-user")

        headers = {
            "Origin": "http://localhost:5173",
            "Authorization": f"Bearer {token}",
        }
        res = auth_client.get("/api/test-cors-auth-protected", headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173")
        self.assertEqual(res.get_json(), {"user": "test-cors-user"})

    def test_30_production_allows_deployed_origin_and_denies_localhost(self):
        """In production environment, configured frontend origin is allowed and localhost/unapproved origins are denied."""
        from app.config import Config

        class ValidProdConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            RESEND_API_KEY = "re_prod_test_key_1234567890"
            RESEND_FROM_EMAIL = "noreply@mail.academixhive.example"
            CORS_ORIGINS = "https://app.academixhive.example"

        prod_app = create_app(ValidProdConfig)

        @prod_app.route("/api/test-prod-ping", methods=["GET"])
        def prod_ping():
            return jsonify({"status": "healthy"}), 200

        prod_client = prod_app.test_client()

        # Allowed deployed origin
        res_deployed = prod_client.get(
            "/api/test-prod-ping",
            headers={"Origin": "https://app.academixhive.example"},
        )
        self.assertEqual(res_deployed.status_code, 200)
        self.assertEqual(
            res_deployed.headers.get("Access-Control-Allow-Origin"),
            "https://app.academixhive.example",
        )

        # Denied unauthorized origin
        res_unauthorized = prod_client.get(
            "/api/test-prod-ping",
            headers={"Origin": "https://unauthorized.example.com"},
        )
        self.assertEqual(res_unauthorized.status_code, 200)
        self.assertIsNone(res_unauthorized.headers.get("Access-Control-Allow-Origin"))

        # Denied localhost origin
        res_local = prod_client.get(
            "/api/test-prod-ping",
            headers={"Origin": "http://localhost:5173"},
        )
        self.assertEqual(res_local.status_code, 200)
        self.assertIsNone(res_local.headers.get("Access-Control-Allow-Origin"))

    def test_31_environment_default_selection_dev_test_prod(self):
        """Resolves environment-appropriate defaults across development, testing, and production."""
        from app.config import (
            DEFAULT_DEV_CORS_ORIGINS,
            DEFAULT_PROD_CORS_ORIGINS,
            get_config_for_env,
            get_default_cors_origins,
            resolve_cors_origins_setting,
        )

        self.assertEqual(get_default_cors_origins("development"), DEFAULT_DEV_CORS_ORIGINS)
        self.assertEqual(get_default_cors_origins("testing"), DEFAULT_DEV_CORS_ORIGINS)
        self.assertEqual(get_default_cors_origins("production"), DEFAULT_PROD_CORS_ORIGINS)

        # resolve_cors_origins_setting uses environment defaults when no override is present
        self.assertEqual(resolve_cors_origins_setting("development"), DEFAULT_DEV_CORS_ORIGINS)
        self.assertEqual(resolve_cors_origins_setting("testing"), DEFAULT_DEV_CORS_ORIGINS)
        self.assertEqual(resolve_cors_origins_setting("production"), DEFAULT_PROD_CORS_ORIGINS)

        # Dynamic classes built by get_config_for_env() reflect the respective default
        dev_cfg = get_config_for_env("development")
        self.assertEqual(dev_cfg.CORS_ORIGINS, DEFAULT_DEV_CORS_ORIGINS)

        prod_cfg = get_config_for_env("production")
        self.assertEqual(prod_cfg.CORS_ORIGINS, DEFAULT_PROD_CORS_ORIGINS)

    def test_32_explicit_production_override_preserved(self):
        """Explicit CORS_ORIGINS overrides are preserved rather than replaced by production defaults."""
        from app.config import Config, resolve_cors_origins_setting

        custom_override = "https://custom-partner.donec.edu.ng"
        self.assertEqual(
            resolve_cors_origins_setting("production", explicit_val=custom_override),
            custom_override,
        )

        class CustomOverrideProdConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            RESEND_API_KEY = "re_prod_test_key_1234567890"
            RESEND_FROM_EMAIL = "noreply@mail.academixhive.example"
            CORS_ORIGINS = custom_override

        app = create_app(CustomOverrideProdConfig)

        @app.route("/api/test-override", methods=["GET"])
        def test_endpoint():
            return jsonify({"status": "ok"}), 200

        client = app.test_client()

        # The custom override origin receives CORS headers
        res_custom = client.get("/api/test-override", headers={"Origin": custom_override})
        self.assertEqual(res_custom.status_code, 200)
        self.assertEqual(res_custom.headers.get("Access-Control-Allow-Origin"), custom_override)

        # Localhost is not allowed
        res_local = client.get("/api/test-override", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res_local.status_code, 200)
        self.assertIsNone(res_local.headers.get("Access-Control-Allow-Origin"))

    def test_33_invalid_ports_and_malformed_urls(self):
        """Rejects origins with empty delimiters, non-numeric or out-of-range ports, malformed IPv6, and invalid hostnames."""
        from app.config import ConfigurationError, validate_cors_origin

        invalid_cases = [
            ("https://example.com?", "origins must not include query parameters"),
            ("https://example.com#", "origins must not include a URL fragment"),
            ("https://example.com:abc", "port must be a valid integer"),
            ("https://example.com:0", "port out of range"),
            ("https://example.com:65536", "port out of range"),
            ("https://example.com:99999", "port out of range"),
            ("https://example.com:", "malformed host authority"),
            ("https://:8080", "missing host or domain"),
            ("https://example.com::8080", "port must be a valid integer"),
            ("https://example..com", "invalid hostname syntax"),
            ("https://.example.com", "invalid hostname syntax"),
            ("https://-example.com", "invalid hostname syntax"),
            ("https://example-.com", "invalid hostname syntax"),
            ("http://[::1", "Invalid IPv6 URL"),
            ("http://::1]", "Invalid IPv6 URL"),
            ("http://[invalid_ipv6]", "does not appear to be an IPv4 or IPv6 address"),
            ("http://[::1]:", "malformed host authority"),
            ("http://[::1]:abc", "port must be a valid integer"),
            ("https://example .com", "origin cannot contain whitespace"),
            ("https://ex ample.com:8080", "origin cannot contain whitespace"),
            ("http://999.999.999.999", "invalid IPv4 address or hostname syntax"),
            ("http://256.1.1.1", "invalid IPv4 address or hostname syntax"),
            ("http://1.2.3.4.5", "invalid IPv4 address or hostname syntax"),
            ("http://01.02.03.04", "invalid IPv4 address or hostname syntax"),
        ]

        for bad_origin, expected_phrase in invalid_cases:
            with self.assertRaises(ConfigurationError) as ctx:
                validate_cors_origin(bad_origin)
            self.assertIn(expected_phrase, str(ctx.exception))

    def test_34_valid_https_origins_and_non_default_ports(self):
        """Preserves and accepts valid HTTPS origins with non-default ports, IDNs, and valid IPv6 origins in dev."""
        from app.config import ConfigurationError, validate_cors_origin

        valid_origins = [
            "https://donec-frontend-xi.vercel.app",
            "https://api.donec.edu.ng:8443",
            "https://portal.donec.edu.ng:3000",
            "https://sub-domain.example.com:65535",
            "https://sub-domain.example.com:1",
            "https://xn--donec-example.com",
        ]

        for valid_origin in valid_origins:
            # Does not raise in dev or production
            validate_cors_origin(valid_origin, is_production=False)
            validate_cors_origin(valid_origin, is_production=True)

        # Valid IPv6 origins accepted in development
        dev_ipv6_origins = [
            "http://[::1]:5173",
            "http://[2001:db8::1]:8080",
            "http://[::1]",
        ]
        for ipv6_origin in dev_ipv6_origins:
            validate_cors_origin(ipv6_origin, is_production=False)

        # In production, loopback IPv6 is strictly forbidden
        with self.assertRaises(ConfigurationError) as ctx:
            validate_cors_origin("http://[::1]:5173", is_production=True)
        self.assertIn("not permitted in production", str(ctx.exception))

    def test_35_create_app_fails_fast_on_invalid_production_cors(self):
        """create_app fails fast with ConfigurationError when production CORS configuration is invalid."""
        from app.config import Config, ConfigurationError

        invalid_prod_configs = [
            ("https://donec.app:99999", "port out of range"),
            ("https://donec.app/api", "origins must not include a URL path"),
            ("", "CORS_ORIGINS must be set and non-empty in production"),
            ("http://localhost:5173", "not permitted in production"),
            ("*", "Wildcard CORS origin '*' is not allowed in production"),
        ]

        for bad_cors, expected_snippet in invalid_prod_configs:
            class BrokenProdConfig(Config):
                ACADEMIXHIVE_ENV = "production"
                SECRET_KEY = "x" * 32
                JWT_SECRET_KEY = "y" * 32
                SCRATCH_CARD_HMAC_SECRET = "z" * 32
                SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
                DEBUG = False
                TESTING = False
                CORS_ORIGINS = bad_cors

            with self.assertRaises(ConfigurationError) as ctx:
                create_app(BrokenProdConfig)
            self.assertIn(expected_snippet, str(ctx.exception))

    def test_36_numeric_ipv4_hostname_validation(self):
        """Valid IPv4 origins are accepted, and malformed dotted-decimal numeric addresses are rejected."""
        from app.config import ConfigurationError, validate_cors_origin

        # Valid IPv4 origins accepted in development
        valid_dev_ipv4 = [
            "http://127.0.0.1:5173",
            "http://127.0.0.1",
            "http://192.168.1.1:8080",
            "http://10.0.0.1",
            "https://198.51.100.1:8443",
        ]
        for origin in valid_dev_ipv4:
            validate_cors_origin(origin, is_production=False)

        # In production, loopback IPv4 is rejected, but public IPv4 is permitted
        validate_cors_origin("https://198.51.100.1:8443", is_production=True)
        with self.assertRaises(ConfigurationError) as ctx:
            validate_cors_origin("http://127.0.0.1:5173", is_production=True)
        self.assertIn("not permitted in production", str(ctx.exception))

        # Malformed dotted-decimal numeric hostnames are strictly rejected in both dev and prod
        invalid_ipv4_origins = [
            "http://999.999.999.999",
            "http://999.999.999.999:8080",
            "http://256.1.1.1",
            "http://256.1.1.1:3000",
            "http://1.2.3.4.5",
            "http://01.02.03.04",
            "https://999.999.999.999",
        ]
        for bad_origin in invalid_ipv4_origins:
            with self.assertRaises(ConfigurationError) as ctx:
                validate_cors_origin(bad_origin, is_production=False)
            self.assertIn("invalid IPv4 address or hostname syntax", str(ctx.exception))

            with self.assertRaises(ConfigurationError) as ctx:
                validate_cors_origin(bad_origin, is_production=True)
            self.assertIn("invalid IPv4 address or hostname syntax", str(ctx.exception))

    def test_37_dns_label_pattern_and_rfc_boundaries(self):
        """DNS_LABEL_PATTERN enforces RFC 1035/1123 label constraints, length bounds, and unicode support."""
        from app.config import DNS_LABEL_PATTERN, ConfigurationError, validate_cors_origin

        # 1. Direct regex compilation and boundary tests
        self.assertTrue(DNS_LABEL_PATTERN.match("a"))
        self.assertTrue(DNS_LABEL_PATTERN.match("1"))
        self.assertTrue(DNS_LABEL_PATTERN.match("a-b"))
        self.assertTrue(DNS_LABEL_PATTERN.match("a--b"))
        self.assertTrue(DNS_LABEL_PATTERN.match("a" * 63))
        self.assertFalse(DNS_LABEL_PATTERN.match("a" * 64))
        self.assertFalse(DNS_LABEL_PATTERN.match("-a"))
        self.assertFalse(DNS_LABEL_PATTERN.match("-label"))
        self.assertFalse(DNS_LABEL_PATTERN.match("a-"))
        self.assertFalse(DNS_LABEL_PATTERN.match("label-"))
        self.assertFalse(DNS_LABEL_PATTERN.match("-"))
        self.assertFalse(DNS_LABEL_PATTERN.match("--"))
        self.assertFalse(DNS_LABEL_PATTERN.match("-a-"))
        self.assertFalse(DNS_LABEL_PATTERN.match(""))
        self.assertFalse(DNS_LABEL_PATTERN.match("a_b"))
        self.assertTrue(DNS_LABEL_PATTERN.match("xn--donec"))
        self.assertTrue(DNS_LABEL_PATTERN.match("münchen"))

        # 2. Origin-level validation tests
        max_valid_origin = f"https://{'a' * 63}.donec.app"
        validate_cors_origin(max_valid_origin, is_production=False)

        valid_hyphen_origin = "https://my-school.donec.app"
        validate_cors_origin(valid_hyphen_origin, is_production=False)

        # Labels exceeding 63 characters
        overlong_origin = f"https://{'a' * 64}.donec.app"
        with self.assertRaises(ConfigurationError) as ctx:
            validate_cors_origin(overlong_origin, is_production=False)
        self.assertIn("invalid hostname syntax", str(ctx.exception))

        overlong_sub_origin = f"https://sub.{'a' * 64}.donec.app"
        with self.assertRaises(ConfigurationError) as ctx:
            validate_cors_origin(overlong_sub_origin, is_production=False)
        self.assertIn("invalid hostname syntax", str(ctx.exception))

        # Leading hyphens in hostname labels
        leading_hyphen_origins = [
            "https://-bad.donec.app",
            "https://sub.-bad.donec.app",
        ]
        for bad_origin in leading_hyphen_origins:
            with self.assertRaises(ConfigurationError) as ctx:
                validate_cors_origin(bad_origin, is_production=False)
            self.assertIn("invalid hostname syntax", str(ctx.exception))

        # Trailing hyphens in hostname labels
        trailing_hyphen_origins = [
            "https://bad-.donec.app",
            "https://sub.bad-.donec.app",
        ]
        for bad_origin in trailing_hyphen_origins:
            with self.assertRaises(ConfigurationError) as ctx:
                validate_cors_origin(bad_origin, is_production=False)
            self.assertIn("invalid hostname syntax", str(ctx.exception))

        # Underscores in hostname labels
        underscore_origin = "https://sub_domain.donec.app"
        with self.assertRaises(ConfigurationError) as ctx:
            validate_cors_origin(underscore_origin, is_production=False)
        self.assertIn("invalid hostname syntax", str(ctx.exception))

    def test_38_numeric_ipv4_additional_boundaries(self):
        """Strictly validates octet bounds, octet counts, and port bounds for IPv4 addresses."""
        from app.config import ConfigurationError, validate_cors_origin

        # Position-dependent octet overflow (> 255)
        bad_octets = [
            "http://256.0.0.1",
            "http://1.256.0.1",
            "http://1.0.256.1",
            "http://1.0.0.256",
            "http://300.300.300.300",
            "http://1.2.3",
            "http://12345",
        ]
        for bad_origin in bad_octets:
            with self.assertRaises(ConfigurationError) as ctx:
                validate_cors_origin(bad_origin, is_production=False)
            self.assertIn("invalid IPv4 address or hostname syntax", str(ctx.exception))

        # Valid IPv4 non-default ports
        validate_cors_origin("http://192.168.1.1:65535", is_production=False)
        validate_cors_origin("http://192.168.1.1:1", is_production=False)

        # Invalid IPv4 ports
        for bad_port_origin in ["http://192.168.1.1:0", "http://192.168.1.1:65536"]:
            with self.assertRaises(ConfigurationError) as ctx:
                validate_cors_origin(bad_port_origin, is_production=False)
            self.assertIn("port out of range", str(ctx.exception))

    def test_39_verification_int_min_value_enforcement(self):
        """Verify min_value argument is enforced consistently across integer helpers."""
        import os
        from unittest.mock import patch
        from app.config import ConfigurationError, _parse_int_setting, parse_verification_int

        # 1. parse_verification_int with custom min_value
        self.assertEqual(parse_verification_int("TEST_PARAM", 5, default=1, min_value=5), 5)
        self.assertEqual(parse_verification_int("TEST_PARAM", "10", default=1, min_value=5), 10)
        self.assertEqual(parse_verification_int("TEST_PARAM", None, default=20, min_value=5), 20)

        with self.assertRaises(ConfigurationError) as ctx:
            parse_verification_int("TEST_PARAM", 4, default=10, min_value=5)
        self.assertIn("TEST_PARAM must be at least 5, received 4", str(ctx.exception))

        with self.assertRaises(ConfigurationError) as ctx:
            parse_verification_int("TEST_PARAM", "3", default=10, min_value=5)
        self.assertIn("TEST_PARAM must be at least 5, received 3", str(ctx.exception))

        # 2. _parse_int_setting passes min_value to parse_verification_int
        with patch.dict(os.environ, {"CUSTOM_TIMEOUT": "2"}, clear=False):
            with self.assertRaises(ConfigurationError) as ctx:
                _parse_int_setting("CUSTOM_TIMEOUT", default=10, min_value=3)
            self.assertIn("CUSTOM_TIMEOUT must be at least 3, received 2", str(ctx.exception))

        with patch.dict(os.environ, {"CUSTOM_TIMEOUT": "5"}, clear=False):
            val = _parse_int_setting("CUSTOM_TIMEOUT", default=10, min_value=3)
            self.assertEqual(val, 5)

    def test_40_production_with_valid_deployed_frontend_origin_succeeds(self):
        """Production configuration with deployed Vercel frontend origin passes validation and sets CORS headers."""
        from app.config import Config

        class ValidProdConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            RESEND_API_KEY = "re_prod_test_key_1234567890"
            RESEND_FROM_EMAIL = "noreply@mail.academixhive.example"
            CORS_ORIGINS = "https://donec-frontend-xi.vercel.app"

        prod_app = create_app(ValidProdConfig)

        @prod_app.route("/api/test-prod-ping", methods=["GET"])
        def test_ping():
            return jsonify({"status": "ok"}), 200

        client = prod_app.test_client()

        # Legitimate production origin receives CORS header
        res = client.get("/api/test-prod-ping", headers={"Origin": "https://donec-frontend-xi.vercel.app"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(
            res.headers.get("Access-Control-Allow-Origin"),
            "https://donec-frontend-xi.vercel.app",
        )

        # Localhost is strictly rejected in production
        res_local = client.get("/api/test-prod-ping", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res_local.status_code, 200)
        self.assertIsNone(res_local.headers.get("Access-Control-Allow-Origin"))

    def test_41_production_with_multiple_valid_origins_succeeds(self):
        """Production configuration accepts multiple valid HTTPS origins separated by commas with whitespace."""
        from app.config import Config

        class MultiOriginProdConfig(Config):
            ACADEMIXHIVE_ENV = "production"
            SECRET_KEY = "x" * 32
            JWT_SECRET_KEY = "y" * 32
            SCRATCH_CARD_HMAC_SECRET = "z" * 32
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
            DEBUG = False
            TESTING = False
            RESEND_API_KEY = "re_prod_test_key_1234567890"
            RESEND_FROM_EMAIL = "noreply@mail.academixhive.example"
            CORS_ORIGINS = " https://donec-frontend-xi.vercel.app , https://portal.donec.edu.ng "

        prod_app = create_app(MultiOriginProdConfig)

        @prod_app.route("/api/test-prod-ping", methods=["GET"])
        def test_ping_multi():
            return jsonify({"status": "ok"}), 200

        client = prod_app.test_client()

        for origin in ["https://donec-frontend-xi.vercel.app", "https://portal.donec.edu.ng"]:
            res = client.get("/api/test-prod-ping", headers={"Origin": origin})
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), origin)

    def test_42_production_default_when_cors_origins_unset_rejected(self):
        """When CORS_ORIGINS is unset in production, startup fails closed with ConfigurationError."""
        import os
        from unittest.mock import patch
        from app.config import Config, ConfigurationError, DEFAULT_PROD_CORS_ORIGINS

        self.assertEqual(DEFAULT_PROD_CORS_ORIGINS, "")

        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "production"}, clear=False):
            # Ensure CORS_ORIGINS is not in os.environ
            os.environ.pop("CORS_ORIGINS", None)

            class DefaultProdConfig(Config):
                ACADEMIXHIVE_ENV = "production"
                SECRET_KEY = "x" * 32
                JWT_SECRET_KEY = "y" * 32
                SCRATCH_CARD_HMAC_SECRET = "z" * 32
                SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy"
                DEBUG = False
                TESTING = False
                CORS_ORIGINS = None  # Force resolution from environment defaults

            with self.assertRaises(ConfigurationError) as ctx:
                create_app(DefaultProdConfig)
            self.assertIn("CORS_ORIGINS must be set and non-empty in production", str(ctx.exception))

    def test_43_academixhive_env_resolution_and_validation(self):
        """ACADEMIXHIVE_ENV is resolved as the sole application environment selector."""
        import os
        from unittest.mock import patch
        from app.config import Config, ConfigurationError, resolve_environment

        # 1. Canonical and alias resolution via ACADEMIXHIVE_ENV
        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "production"}, clear=False):
            self.assertEqual(resolve_environment(), "production")

        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "prod"}, clear=False):
            self.assertEqual(resolve_environment(), "production")

        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "testing"}, clear=False):
            self.assertEqual(resolve_environment(), "testing")

        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "test"}, clear=False):
            self.assertEqual(resolve_environment(), "testing")

        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "dev"}, clear=False):
            self.assertEqual(resolve_environment(), "development")

        # 2. Absent or whitespace defaults to development
        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "   "}, clear=False):
            self.assertEqual(resolve_environment(), "development")

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ACADEMIXHIVE_ENV", None)
            self.assertEqual(resolve_environment(), "development")

        # 3. Invalid ACADEMIXHIVE_ENV raises ConfigurationError
        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "invalid_stage"}, clear=False):
            with self.assertRaises(ConfigurationError) as ctx:
                resolve_environment()
            self.assertIn("Invalid ACADEMIXHIVE_ENV", str(ctx.exception))

        # 4. create_app sets ACADEMIXHIVE_ENV on app.config
        class TestingSubclass(Config):
            ACADEMIXHIVE_ENV = "testing"

        test_app = create_app(TestingSubclass)
        self.assertEqual(test_app.config["ACADEMIXHIVE_ENV"], "testing")

    def test_44_dev_and_testing_startup_without_email_credentials(self):
        """Development and testing environments initialize cleanly without live email credentials."""
        import os
        from unittest.mock import patch
        from app.config import get_config_for_env

        clean_env = {
            "DATABASE_URL": "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy",
            "FLASK_SECRET_KEY": "x" * 32,
            "JWT_SECRET_KEY": "y" * 32,
            "SCRATCH_CARD_HMAC_SECRET": "z" * 32,
        }
        for target_env in ("development", "testing"):
            env_vars = dict(clean_env, ACADEMIXHIVE_ENV=target_env)
            with patch.dict(os.environ, env_vars, clear=True):
                cfg = get_config_for_env(target_env)
                app = create_app(cfg)
                self.assertEqual(app.config["ACADEMIXHIVE_ENV"], target_env)
                self.assertIsNone(app.config["RESEND_API_KEY"])
                self.assertEqual(app.config["RESEND_TIMEOUT"], 10.0)

    def test_45_production_email_config_validation_and_sandbox_rejection(self):
        """Production validation enforces explicit provider, API key, verified non-sandbox sender, timeout, and reply-to."""
        from app.config import Config, ConfigurationError, validate_production_config

        def make_prod_cfg(**overrides):
            base = {
                "ACADEMIXHIVE_ENV": "production",
                "SECRET_KEY": "x" * 32,
                "JWT_SECRET_KEY": "y" * 32,
                "SCRATCH_CARD_HMAC_SECRET": "z" * 32,
                "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg://dummy:dummy@localhost:5432/donec_dummy",
                "DEBUG": False,
                "TESTING": False,
                "EXPOSE_ERROR_DETAILS": False,
                "CORS_ORIGINS": "https://app.academixhive.example",
                "RESEND_API_KEY": "re_live_secret_must_never_leak_12345",
                "RESEND_FROM_EMAIL": "noreply@mail.academixhive.example",
                "RESEND_FROM_NAME": "AcademixHive",
                "RESEND_REPLY_TO": "support@academixhive.example",
                "RESEND_TIMEOUT": 10,
            }
            base.update(overrides)
            return base

        # Valid config passes
        validate_production_config(make_prod_cfg())

        # Missing API key fails without echoing secrets
        with self.assertRaises(ConfigurationError) as ctx_key:
            validate_production_config(make_prod_cfg(RESEND_API_KEY=""))
        self.assertIn("RESEND_API_KEY must be set in production", str(ctx_key.exception))

        # Resend sandbox domain rejected (onboarding@resend.dev and *.resend.dev)
        for sandbox_addr in ("onboarding@resend.dev", "alerts@sub.resend.dev"):
            with self.assertRaises(ConfigurationError) as ctx_sb:
                validate_production_config(make_prod_cfg(RESEND_FROM_EMAIL=sandbox_addr))
            self.assertIn("sandbox sender address", str(ctx_sb.exception))

        # Invalid sender or reply-to rejected
        with self.assertRaises(ConfigurationError) as ctx_from:
            validate_production_config(make_prod_cfg(RESEND_FROM_EMAIL="invalid-sender"))
        self.assertIn("valid email address", str(ctx_from.exception))

        with self.assertRaises(ConfigurationError) as ctx_rt:
            validate_production_config(make_prod_cfg(RESEND_REPLY_TO="bad-reply-to"))
        self.assertIn("RESEND_REPLY_TO must be a valid email address", str(ctx_rt.exception))

        # Invalid RESEND_TIMEOUT rejected and secret never appears in error text
        secret = "re_live_secret_must_never_leak_12345"
        with self.assertRaises(ConfigurationError) as ctx_to:
            validate_production_config(make_prod_cfg(RESEND_TIMEOUT="999", RESEND_API_KEY=secret))
        self.assertIn("RESEND_TIMEOUT cannot exceed 60.0 seconds", str(ctx_to.exception))
        self.assertNotIn(secret, str(ctx_to.exception))

    def test_46_resend_timeout_validation_and_dynamic_env_reads(self):
        """parse_timeout_setting and get_config_for_env validate RESEND_TIMEOUT dynamically without stale Config."""
        import os
        from unittest.mock import patch
        from app.config import ConfigurationError, get_config_for_env, parse_timeout_setting

        self.assertEqual(parse_timeout_setting("RESEND_TIMEOUT", None), 10.0)
        self.assertEqual(parse_timeout_setting("RESEND_TIMEOUT", "15.5"), 15.5)

        for bad in (True, False, 0, -5, "abc", 61, float("inf"), float("nan")):
            with self.assertRaises(ConfigurationError):
                parse_timeout_setting("RESEND_TIMEOUT", bad)

        with patch.dict(
            os.environ,
            {
                "ACADEMIXHIVE_ENV": "testing",
                "RESEND_API_KEY": "re_dynamic_fresh_key",
                "RESEND_TIMEOUT": "12",
                "RESEND_REPLY_TO": "help@academixhive.example",
            },
            clear=False,
        ):
            cfg = get_config_for_env("testing")
            self.assertEqual(cfg.RESEND_API_KEY, "re_dynamic_fresh_key")
            self.assertEqual(cfg.RESEND_TIMEOUT, 12.0)
            self.assertEqual(cfg.RESEND_REPLY_TO, "help@academixhive.example")

    def test_47_resend_from_name_and_reply_to_strict_validation(self):
        """Production validation rejects CR/LF, control chars, and unsafe RESEND_FROM_NAME / RESEND_REPLY_TO while preserving legitimate names."""
        from app.config import ConfigurationError, validate_production_config

        def make_prod_cfg(**overrides):
            base = {
                "ACADEMIXHIVE_ENV": "production",
                "SECRET_KEY": "x" * 32,
                "JWT_SECRET_KEY": "y" * 32,
                "SCRATCH_CARD_HMAC_SECRET": "z" * 32,
                "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg://dummy:dummy@localhost:5432/test_db",
                "DEBUG": False,
                "TESTING": False,
                "EXPOSE_ERROR_DETAILS": False,
                "CORS_ORIGINS": "https://app.academixhive.example",
                "RESEND_API_KEY": "re_live_key_valid_1234567890",
                "RESEND_FROM_EMAIL": "noreply@mail.academixhive.example",
                "RESEND_FROM_NAME": "AcademixHive",
                "RESEND_REPLY_TO": "support@academixhive.example",
                "RESEND_TIMEOUT": 10,
            }
            base.update(overrides)
            return base

        # Legitimate display names preserved
        for valid_name in (
            None,
            "",
            "   ",
            "AcademixHive",
            "St. Jude's High School",
            "King's College (Lagos)",
            'AcademixHive "Official"',
            "École Internationale",
        ):
            validate_production_config(make_prod_cfg(RESEND_FROM_NAME=valid_name))

        # Unsafe/invalid RESEND_FROM_NAME rejected (including whitespace CR/LF)
        for bad_name in (
            "Academix\r\nBcc: evil@test.com",
            "\r\n",
            "Academix\x00Hive",
            "Admin <spoof@evil.com>",
            '""',
            123,
            "A" * 256,
        ):
            with self.assertRaises(ConfigurationError):
                validate_production_config(make_prod_cfg(RESEND_FROM_NAME=bad_name))

        # Legacy EMAIL_FROM / EMAIL_FROM_NAME are ignored (RESEND_FROM_EMAIL required directly)
        with self.assertRaises(ConfigurationError) as ctx_legacy_ignored:
            validate_production_config(
                make_prod_cfg(
                    RESEND_FROM_EMAIL=None,
                    EMAIL_FROM="legacy@mail.academixhive.example",
                )
            )
        self.assertIn("RESEND_FROM_EMAIL must be set in production", str(ctx_legacy_ignored.exception))

        # CR/LF and control chars in RESEND_FROM_EMAIL and RESEND_REPLY_TO rejected even on edges
        for bad_email in (
            "\r\n",
            "support@academixhive.example\r\n",
            "\nsupport@academixhive.example",
            "support@academixhive.example\x00",
            "a..b@academixhive.example",
            "a@b.com,c@d.com",
            123,
        ):
            with self.assertRaises(ConfigurationError):
                validate_production_config(make_prod_cfg(RESEND_REPLY_TO=bad_email))

        for bad_sender in (
            "\r\n",
            "noreply@mail.academixhive.example\r\n",
            "noreply@mail.academixhive.example\x00",
        ):
            with self.assertRaises(ConfigurationError):
                validate_production_config(make_prod_cfg(RESEND_FROM_EMAIL=bad_sender))

    def test_48_config_and_get_config_for_env_consistent_email_resolution_and_factory_validation(self):
        """Config, get_config_for_env(), and create_app() resolve identical Resend config for production validation."""
        import os
        import runpy
        from unittest.mock import patch
        from app.config import validate_production_config

        prod_env = {
            "ACADEMIXHIVE_ENV": "production",
            "FLASK_SECRET_KEY": "x" * 32,
            "JWT_SECRET_KEY": "y" * 32,
            "SCRATCH_CARD_HMAC_SECRET": "z" * 32,
            "DATABASE_URL": "postgresql+psycopg://dummy:dummy@localhost:5432/test_db",
            "CORS_ORIGINS": "https://app.academixhive.example",
            "RESEND_API_KEY": "re_factory_live_key_123456",
            "RESEND_FROM_EMAIL": "noreply@mail.academixhive.example",
            "RESEND_FROM_NAME": "AcademixHive Portal",
            "RESEND_REPLY_TO": "help@academixhive.example",
            "RESEND_TIMEOUT": "15",
        }
        with patch.dict(os.environ, prod_env, clear=True):
            fresh_ns = runpy.run_path(
                os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "config.py")
            )
            fresh_base_cfg = fresh_ns["Config"]
            fresh_dyn_cfg = fresh_ns["get_config_for_env"]()

            for key in (
                "RESEND_API_KEY",
                "RESEND_FROM_EMAIL",
                "RESEND_FROM_NAME",
                "RESEND_REPLY_TO",
                "RESEND_TIMEOUT",
            ):
                self.assertEqual(getattr(fresh_base_cfg, key), getattr(fresh_dyn_cfg, key))
            self.assertFalse(hasattr(fresh_base_cfg, "EMAIL_FROM"))
            self.assertFalse(hasattr(fresh_base_cfg, "EMAIL_FROM_NAME"))
            self.assertFalse(hasattr(fresh_dyn_cfg, "EMAIL_FROM"))
            self.assertFalse(hasattr(fresh_dyn_cfg, "EMAIL_FROM_NAME"))

            with patch("app.validate_production_config", wraps=validate_production_config) as spy_val:
                prod_app = create_app()
                spy_val.assert_called_once()
                passed_cfg = spy_val.call_args[0][0]
                self.assertEqual(passed_cfg.get("RESEND_API_KEY"), "re_factory_live_key_123456")
                self.assertEqual(passed_cfg.get("RESEND_FROM_EMAIL"), "noreply@mail.academixhive.example")
                self.assertEqual(passed_cfg.get("RESEND_FROM_NAME"), "AcademixHive Portal")
                self.assertEqual(passed_cfg.get("RESEND_REPLY_TO"), "help@academixhive.example")
                self.assertEqual(passed_cfg.get("RESEND_TIMEOUT"), 15.0)
                self.assertEqual(prod_app.config["RESEND_TIMEOUT"], 15.0)

            prod_app_base = create_app(fresh_base_cfg)
            self.assertEqual(prod_app_base.config["RESEND_API_KEY"], "re_factory_live_key_123456")
            self.assertEqual(prod_app_base.config["RESEND_FROM_NAME"], "AcademixHive Portal")
            self.assertEqual(prod_app_base.config["RESEND_REPLY_TO"], "help@academixhive.example")
            self.assertEqual(prod_app_base.config["RESEND_TIMEOUT"], 15.0)


if __name__ == "__main__":
    unittest.main()
