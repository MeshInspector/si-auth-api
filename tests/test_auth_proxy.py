import base64
import json
import os
import sys
import threading
import types
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

os.environ.setdefault("COGNITO_CLIENT_ID", "cognito-client")
os.environ.setdefault("COGNITO_USER_POOL_ID", "us-east-1_test")

if "boto3" not in sys.modules:
    botocore = types.ModuleType("botocore")
    botocore_exceptions = types.ModuleType("botocore.exceptions")
    botocore_exceptions.ClientError = type("ClientError", (Exception,), {})
    botocore.exceptions = botocore_exceptions
    sys.modules["botocore"] = botocore
    sys.modules["botocore.exceptions"] = botocore_exceptions
    boto3 = types.ModuleType("boto3")
    boto3.client = lambda *_args, **_kwargs: None
    sys.modules["boto3"] = boto3

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "auth_proxy"))
import handler  # noqa: E402


class NotAuthorizedException(Exception):
    pass


class FakeCognito:
    def __init__(self, result=None):
        self.result = result
        self.calls = []
        self.exceptions = types.SimpleNamespace(
            NotAuthorizedException=NotAuthorizedException,
            UserNotFoundException=type("UserNotFoundException", (Exception,), {}),
        )

    def initiate_auth(self, **kwargs):
        self.calls.append(kwargs)
        if getattr(self, "error", None):
            raise self.error
        if self.result is None:
            raise NotAuthorizedException()
        return {"AuthenticationResult": self.result}


class FakeKeycloak:
    def __init__(self):
        self.status = 200
        self.body = {"access_token": "kc-access", "refresh_token": "kc-refresh-next", "expires_in": 300}
        self.requests = []
        keycloak = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers["Content-Length"])
                keycloak.requests.append((self.path, urllib.parse.parse_qs(self.rfile.read(length).decode())))
                payload = json.dumps(keycloak.body).encode()
                self.send_response(keycloak.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def keycloak_refresh_token(issuer, **claims):
    def segment(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{segment({'alg': 'HS512'})}.{segment({'iss': issuer, 'typ': 'Offline', **claims})}.signature"


def refresh_event(refresh_token, **extra):
    return {"routeKey": "POST /v1/auth/refresh", "body": json.dumps({"refreshToken": refresh_token, **extra})}


class RefreshTest(unittest.TestCase):
    def setUp(self):
        self.keycloak = FakeKeycloak()
        self.other_keycloak = FakeKeycloak()
        self.issuer = f"{self.keycloak.base_url}/realms/main"
        self.other_issuer = f"{self.other_keycloak.base_url}/realms/main"
        self.cognito = FakeCognito()
        self.original = (handler.CONFIG, handler.COGNITO_CLIENT)
        handler.CONFIG = dict(
            handler.CONFIG,
            keycloak_issuers=[self.issuer, self.other_issuer],
            keycloak_client_id="smileinspector",
        )
        handler.COGNITO_CLIENT = self.cognito

    def tearDown(self):
        handler.CONFIG, handler.COGNITO_CLIENT = self.original
        self.keycloak.close()
        self.other_keycloak.close()

    def refresh(self, refresh_token, **extra):
        response = handler.lambda_handler(refresh_event(refresh_token, **extra), None)
        return response["statusCode"], json.loads(response["body"])

    def test_keycloak_token_is_refreshed_by_keycloak_without_touching_cognito(self):
        refresh_token = keycloak_refresh_token(self.issuer)
        status, body = self.refresh(refresh_token)

        self.assertEqual(200, status)
        self.assertEqual({"accessToken": "kc-access", "refreshToken": refresh_token, "expiresIn": 300}, body)
        self.assertEqual([], self.cognito.calls)
        path, form = self.keycloak.requests[0]
        self.assertEqual("/realms/main/protocol/openid-connect/token", path)
        self.assertEqual(["refresh_token"], form["grant_type"])
        self.assertEqual(["smileinspector"], form["client_id"])

    def test_an_online_refresh_token_is_replaced_by_the_one_keycloak_rotated_it_to(self):
        status, body = self.refresh(keycloak_refresh_token(self.issuer, typ="Refresh"))

        self.assertEqual(200, status)
        self.assertEqual("kc-refresh-next", body["refreshToken"])

    def test_keycloak_token_is_refreshed_by_the_client_that_issued_it(self):
        status, _ = self.refresh(keycloak_refresh_token(self.issuer, azp="si-wasm"), clientId="smileinspector")

        self.assertEqual(200, status)
        _, form = self.keycloak.requests[0]
        self.assertEqual(["si-wasm"], form["client_id"])

    def test_token_goes_to_the_keycloak_host_that_issued_it(self):
        status, _ = self.refresh(keycloak_refresh_token(self.other_issuer))

        self.assertEqual(200, status)
        self.assertEqual([], self.keycloak.requests)
        self.assertEqual(1, len(self.other_keycloak.requests))

    def test_cognito_token_falls_back_to_cognito_after_keycloak_rejects_it(self):
        self.keycloak.status = 400
        self.keycloak.body = {"error": "invalid_grant"}
        self.cognito.result = {"AccessToken": "cg-access", "ExpiresIn": 3600}

        status, body = self.refresh("cognito.opaque.refresh.token.jwe")

        self.assertEqual(200, status)
        self.assertEqual({"accessToken": "cg-access", "refreshToken": "cognito.opaque.refresh.token.jwe", "expiresIn": 3600}, body)
        self.assertEqual(1, len(self.keycloak.requests))
        self.assertEqual("cognito-client", self.cognito.calls[0]["ClientId"])

    def test_keycloak_id_token_is_returned(self):
        self.keycloak.body = dict(self.keycloak.body, id_token="kc-id")

        _, body = self.refresh(keycloak_refresh_token(self.issuer))

        self.assertEqual("kc-id", body["idToken"])

    def test_cognito_id_token_is_returned(self):
        handler.CONFIG = dict(handler.CONFIG, keycloak_issuers=[])
        self.cognito.result = {"AccessToken": "cg-access", "IdToken": "cg-id", "ExpiresIn": 3600}

        _, body = self.refresh("cognito.opaque.refresh.token.jwe")

        self.assertEqual("cg-id", body["idToken"])

    def test_cognito_refresh_uses_the_client_that_issued_the_token(self):
        handler.CONFIG = dict(handler.CONFIG, keycloak_issuers=[])
        self.cognito.result = {"AccessToken": "cg-access", "ExpiresIn": 3600}

        status, _ = self.refresh("cognito.opaque.refresh.token.jwe", clientId="embed-client")

        self.assertEqual(200, status)
        self.assertEqual("embed-client", self.cognito.calls[0]["ClientId"])

    def test_token_rejected_by_both_providers_is_401(self):
        self.keycloak.status = 400
        self.keycloak.body = {"error": "invalid_grant"}

        status, body = self.refresh(keycloak_refresh_token(self.issuer))

        self.assertEqual(401, status)
        self.assertEqual({"message": "Invalid refresh token"}, body)

    def test_rejected_keycloak_token_with_keycloak_client_is_401(self):
        self.keycloak.status = 400
        self.keycloak.body = {"error": "invalid_grant"}
        self.cognito.error = cognito_error("ResourceNotFoundException", "User pool client smileinspector does not exist.")

        status, body = self.refresh(keycloak_refresh_token(self.issuer), clientId="smileinspector")

        self.assertEqual(401, status)
        self.assertEqual({"message": "Invalid refresh token"}, body)

    def test_keycloak_outage_is_not_reported_as_a_dead_refresh_token(self):
        self.keycloak.status = 503

        status, body = self.refresh(keycloak_refresh_token(self.issuer))

        self.assertEqual(502, status)
        self.assertEqual({"message": "Upstream error"}, body)
        self.assertEqual(1, len(self.cognito.calls))

    def test_without_keycloak_issuers_only_cognito_is_used(self):
        handler.CONFIG = dict(handler.CONFIG, keycloak_issuers=[])
        self.cognito.result = {"AccessToken": "cg-access", "RefreshToken": "cg-refresh", "ExpiresIn": 3600}

        status, body = self.refresh(keycloak_refresh_token(self.issuer))

        self.assertEqual(200, status)
        self.assertEqual("cg-access", body["accessToken"])
        self.assertEqual([], self.keycloak.requests)


def login_event(login, password, headers=None, **extra):
    return {
        "routeKey": "POST /v1/auth/login",
        "headers": headers or {},
        "body": json.dumps({"login": login, "password": password, **extra}),
    }


class LoginTest(unittest.TestCase):
    def setUp(self):
        self.keycloak = FakeKeycloak()
        self.other_keycloak = FakeKeycloak()
        self.cognito = FakeCognito()
        self.original = (handler.CONFIG, handler.COGNITO_CLIENT)
        handler.CONFIG = dict(
            handler.CONFIG,
            keycloak_issuers=[f"{self.keycloak.base_url}/realms/main", f"{self.other_keycloak.base_url}/realms/main"],
            keycloak_client_id="smileinspector",
        )
        handler.COGNITO_CLIENT = self.cognito

    def tearDown(self):
        handler.CONFIG, handler.COGNITO_CLIENT = self.original
        self.keycloak.close()
        self.other_keycloak.close()

    def login(self, headers=None, **extra):
        response = handler.lambda_handler(login_event("user@example.com", "secret", headers, **extra), None)
        return response["statusCode"], json.loads(response["body"])

    def test_federation_check_goes_straight_to_cognito(self):
        self.cognito.result = {"AccessToken": "cg-access", "RefreshToken": "cg-refresh", "ExpiresIn": 3600}

        status, body = self.login(headers={"x-si-auth-provider": "cognito"})

        self.assertEqual(200, status)
        self.assertEqual("cg-access", body["accessToken"])
        self.assertEqual([], self.keycloak.requests)
        self.assertEqual([], self.other_keycloak.requests)

    def test_federation_check_with_a_wrong_password_is_401_without_keycloak(self):
        status, body = self.login(headers={"x-si-auth-provider": "cognito"})

        self.assertEqual(401, status)
        self.assertEqual({"message": "Invalid credentials"}, body)
        self.assertEqual([], self.keycloak.requests)

    def reject(self, keycloak):
        keycloak.status = 401
        keycloak.body = {"error": "invalid_grant"}

    def test_keycloak_login_does_not_touch_cognito(self):
        status, body = self.login()

        self.assertEqual(200, status)
        self.assertEqual({"accessToken": "kc-access", "refreshToken": "kc-refresh-next", "expiresIn": 300}, body)
        self.assertEqual([], self.cognito.calls)
        self.assertEqual([], self.other_keycloak.requests)
        path, form = self.keycloak.requests[0]
        self.assertEqual("/realms/main/protocol/openid-connect/token", path)
        self.assertEqual(["password"], form["grant_type"])
        self.assertEqual(["smileinspector"], form["client_id"])
        self.assertEqual(["user@example.com"], form["username"])
        self.assertEqual(["secret"], form["password"])

    # Every issuer is the same realm behind another hostname: a second try would only double the failed attempts
    # and, for a hostname behind the on-premise proxy, turn a wrong password into an upstream error when it is down.
    def test_only_the_first_keycloak_issuer_is_tried(self):
        self.reject(self.keycloak)
        self.cognito.result = {"AccessToken": "cg-access", "RefreshToken": "cg-refresh", "ExpiresIn": 3600}

        status, body = self.login()

        self.assertEqual(200, status)
        self.assertEqual("cg-access", body["accessToken"])
        self.assertEqual([], self.other_keycloak.requests)

    def test_falls_back_to_cognito_when_keycloak_rejects(self):
        self.reject(self.keycloak)
        self.reject(self.other_keycloak)
        self.cognito.result = {"AccessToken": "cg-access", "RefreshToken": "cg-refresh", "ExpiresIn": 3600}

        status, body = self.login()

        self.assertEqual(200, status)
        self.assertEqual({"accessToken": "cg-access", "refreshToken": "cg-refresh", "expiresIn": 3600}, body)
        self.assertEqual("USER_PASSWORD_AUTH", self.cognito.calls[0]["AuthFlow"])

    def test_falls_back_to_cognito_when_keycloak_is_down(self):
        self.keycloak.status = 503
        self.other_keycloak.status = 503
        self.cognito.result = {"AccessToken": "cg-access", "RefreshToken": "cg-refresh", "ExpiresIn": 3600}

        status, body = self.login()

        self.assertEqual(200, status)
        self.assertEqual("cg-access", body["accessToken"])

    def test_keycloak_id_token_is_returned(self):
        self.keycloak.body = dict(self.keycloak.body, id_token="kc-id")

        _, body = self.login()

        self.assertEqual("kc-id", body["idToken"])
        self.assertEqual(["openid offline_access"], self.keycloak.requests[0][1]["scope"])

    def test_cognito_login_returns_id_token_and_uses_requested_client(self):
        self.reject(self.keycloak)
        self.reject(self.other_keycloak)
        self.cognito.result = {"AccessToken": "cg-access", "RefreshToken": "cg-refresh", "IdToken": "cg-id", "ExpiresIn": 3600}

        status, body = self.login(clientId="embed-client")

        self.assertEqual(200, status)
        self.assertEqual("cg-id", body["idToken"])
        self.assertEqual("embed-client", self.cognito.calls[0]["ClientId"])

    def test_credentials_rejected_everywhere_is_401(self):
        self.reject(self.keycloak)
        self.reject(self.other_keycloak)

        status, body = self.login()

        self.assertEqual(401, status)
        self.assertEqual({"message": "Invalid credentials"}, body)

    def test_keycloak_outage_is_not_reported_as_wrong_credentials(self):
        self.keycloak.status = 503
        self.reject(self.other_keycloak)

        status, body = self.login()

        self.assertEqual(502, status)
        self.assertEqual({"message": "Upstream error"}, body)

    def test_without_keycloak_issuers_only_cognito_is_used(self):
        handler.CONFIG = dict(handler.CONFIG, keycloak_issuers=[])
        self.cognito.result = {"AccessToken": "cg-access", "RefreshToken": "cg-refresh", "ExpiresIn": 3600}

        status, _ = self.login()

        self.assertEqual(200, status)
        self.assertEqual([], self.keycloak.requests)
        self.assertEqual(1, len(self.cognito.calls))


class FakeKeycloakRealm:
    def __init__(self):
        self.userinfo_status = 200
        self.password_status = 200
        self.admin_token_status = 200
        self.reset_status = 204
        self.requests = []
        realm = self

        class Handler(BaseHTTPRequestHandler):
            def reply(self, status, payload=None):
                data = json.dumps(payload).encode() if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def read_body(self):
                return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

            def do_GET(self):
                realm.requests.append(("GET", self.path, self.headers["Authorization"], None))
                self.reply(realm.userinfo_status, {"sub": "user-id", "preferred_username": "user@example.com"})

            def do_POST(self):
                form = urllib.parse.parse_qs(self.read_body())
                realm.requests.append(("POST", self.path, None, form))
                if form["grant_type"] == ["client_credentials"]:
                    self.reply(realm.admin_token_status, {"access_token": "admin-access", "expires_in": 60})
                else:
                    self.reply(realm.password_status, {"access_token": "a", "refresh_token": "r", "expires_in": 60})

            def do_PUT(self):
                realm.requests.append(("PUT", self.path, self.headers["Authorization"], json.loads(self.read_body())))
                self.reply(realm.reset_status, {"error": "invalidPasswordMinLengthMessage"} if realm.reset_status == 400 else None)

            def log_message(self, *_args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_port}/realms/main"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeCognitoPasswords:
    def __init__(self):
        self.calls = []
        self.exceptions = types.SimpleNamespace(
            NotAuthorizedException=NotAuthorizedException,
            InvalidPasswordException=type("InvalidPasswordException", (Exception,), {}),
            LimitExceededException=type("LimitExceededException", (Exception,), {}),
        )

    def change_password(self, **kwargs):
        self.calls.append(kwargs)


def access_token(issuer):
    return keycloak_refresh_token(issuer)


def change_password_event(token):
    return {
        "routeKey": "POST /v1/auth/change-password",
        "headers": {"authorization": f"Bearer {token}"},
        "body": json.dumps({"oldPassword": "old-secret", "newPassword": "new-secret"}),
    }


class ChangePasswordTest(unittest.TestCase):
    def setUp(self):
        self.realm = FakeKeycloakRealm()
        self.cognito = FakeCognitoPasswords()
        self.original = (handler.CONFIG, handler.COGNITO_CLIENT)
        handler.CONFIG = dict(
            handler.CONFIG,
            keycloak_issuers=[self.realm.issuer],
            keycloak_client_id="smileinspector",
            keycloak_admin_client_id="si-backend",
            keycloak_admin_client_secret="s3cret",
        )
        handler.COGNITO_CLIENT = self.cognito

    def tearDown(self):
        handler.CONFIG, handler.COGNITO_CLIENT = self.original
        self.realm.close()

    def change_password(self, token):
        response = handler.lambda_handler(change_password_event(token), None)
        return response["statusCode"], json.loads(response["body"])

    def test_keycloak_token_changes_password_through_admin_api(self):
        token = access_token(self.realm.issuer)

        status, body = self.change_password(token)

        self.assertEqual(200, status)
        self.assertEqual({"message": "Password changed"}, body)
        self.assertEqual([], self.cognito.calls)
        userinfo, password_check, admin_token, reset = self.realm.requests
        self.assertEqual(("GET", "/realms/main/protocol/openid-connect/userinfo", f"Bearer {token}"), userinfo[:3])
        self.assertEqual(["password"], password_check[3]["grant_type"])
        self.assertEqual(["user@example.com"], password_check[3]["username"])
        self.assertEqual(["old-secret"], password_check[3]["password"])
        self.assertEqual(["si-backend"], admin_token[3]["client_id"])
        self.assertEqual(["s3cret"], admin_token[3]["client_secret"])
        self.assertEqual(
            ("PUT", "/admin/realms/main/users/user-id/reset-password", "Bearer admin-access",
             {"type": "password", "value": "new-secret", "temporary": False}),
            reset,
        )

    def test_cognito_token_goes_to_cognito(self):
        status, _ = self.change_password("cognito.access.token")

        self.assertEqual(200, status)
        self.assertEqual([], self.realm.requests)
        self.assertEqual("cognito.access.token", self.cognito.calls[0]["AccessToken"])

    def test_rejected_access_token_is_401(self):
        self.realm.userinfo_status = 401

        status, body = self.change_password(access_token(self.realm.issuer))

        self.assertEqual(401, status)
        self.assertEqual({"message": "Missing or invalid access token"}, body)
        self.assertEqual(1, len(self.realm.requests))

    def test_wrong_old_password_is_401_and_password_is_not_reset(self):
        self.realm.password_status = 401

        status, body = self.change_password(access_token(self.realm.issuer))

        self.assertEqual(401, status)
        self.assertEqual({"message": "Invalid credentials"}, body)
        self.assertNotIn("PUT", [request[0] for request in self.realm.requests])

    def test_password_policy_violation_is_400(self):
        self.realm.reset_status = 400

        status, body = self.change_password(access_token(self.realm.issuer))

        self.assertEqual(400, status)
        self.assertEqual({"message": "Password does not meet requirements"}, body)

    def test_broken_admin_client_is_upstream_error_not_user_error(self):
        self.realm.admin_token_status = 401

        status, body = self.change_password(access_token(self.realm.issuer))

        self.assertEqual(502, status)
        self.assertEqual({"message": "Upstream error"}, body)

    def test_missing_admin_secret_is_upstream_error(self):
        handler.CONFIG = dict(handler.CONFIG, keycloak_admin_client_secret="")

        status, _ = self.change_password(access_token(self.realm.issuer))

        self.assertEqual(502, status)

    def test_keycloak_outage_is_upstream_error(self):
        self.realm.userinfo_status = 503

        status, _ = self.change_password(access_token(self.realm.issuer))

        self.assertEqual(502, status)

    def test_without_keycloak_issuers_keycloak_token_goes_to_cognito(self):
        handler.CONFIG = dict(handler.CONFIG, keycloak_issuers=[])

        status, _ = self.change_password(access_token(self.realm.issuer))

        self.assertEqual(200, status)
        self.assertEqual([], self.realm.requests)
        self.assertEqual(1, len(self.cognito.calls))


class WithoutKeycloakVariablesTest(unittest.TestCase):
    def setUp(self):
        self.saved_env = {name: os.environ.pop(name) for name in ("KEYCLOAK_ISSUERS", "KEYCLOAK_CLIENT_ID") if name in os.environ}
        self.original = (handler.CONFIG, handler.COGNITO_CLIENT)
        handler.CONFIG = handler._load_config()
        handler.COGNITO_CLIENT = self.cognito = FakeCognito(
            {"AccessToken": "cg-access", "RefreshToken": "cg-refresh", "ExpiresIn": 3600}
        )

    def tearDown(self):
        handler.CONFIG, handler.COGNITO_CLIENT = self.original
        os.environ.update(self.saved_env)

    def test_refresh_goes_straight_to_cognito(self):
        response = handler.lambda_handler(refresh_event(keycloak_refresh_token("https://id.dev.example.com/realms/main")), None)

        self.assertEqual(200, response["statusCode"])
        self.assertEqual("cg-access", json.loads(response["body"])["accessToken"])
        self.assertEqual(1, len(self.cognito.calls))

    def test_login_goes_straight_to_cognito(self):
        response = handler.lambda_handler(login_event("user@example.com", "secret"), None)

        self.assertEqual(200, response["statusCode"])
        self.assertEqual(1, len(self.cognito.calls))


def cognito_error(code, message):
    class CognitoError(handler.ClientError):
        def __init__(self):
            Exception.__init__(self, message)
            self.response = {"Error": {"Code": code, "Message": message}}

    return CognitoError()


class FakeCognitoAccounts:
    def __init__(self):
        self.calls = []
        self.error = None
        self.delivery = {"CodeDeliveryDetails": {"Destination": "u***@example.com", "DeliveryMedium": "EMAIL"}}

    def record(self, name, kwargs, result):
        self.calls.append((name, kwargs))
        if self.error:
            raise self.error
        return result

    def sign_up(self, **kwargs):
        return self.record("sign_up", kwargs, {"UserConfirmed": False, **self.delivery})

    def confirm_sign_up(self, **kwargs):
        return self.record("confirm_sign_up", kwargs, {})

    def resend_confirmation_code(self, **kwargs):
        return self.record("resend_confirmation_code", kwargs, self.delivery)

    def forgot_password(self, **kwargs):
        return self.record("forgot_password", kwargs, self.delivery)

    def confirm_forgot_password(self, **kwargs):
        return self.record("confirm_forgot_password", kwargs, {})

    def revoke_token(self, **kwargs):
        return self.record("revoke_token", kwargs, {})


def auth_event(route, **body):
    return {"routeKey": f"POST /v1/auth/{route}", "body": json.dumps(body)}


class CognitoAccountsTest(unittest.TestCase):
    def setUp(self):
        self.cognito = FakeCognitoAccounts()
        self.original = (handler.CONFIG, handler.COGNITO_CLIENT)
        handler.CONFIG = dict(handler.CONFIG, keycloak_issuers=[])
        handler.COGNITO_CLIENT = self.cognito

    def tearDown(self):
        handler.CONFIG, handler.COGNITO_CLIENT = self.original

    def call(self, route, **body):
        response = handler.lambda_handler(auth_event(route, **body), None)
        return response["statusCode"], json.loads(response["body"])

    def test_signup_goes_to_cognito_with_requested_client(self):
        status, body = self.call("signup", login="user@example.com", password="Secret1!", clientId="app-client")

        self.assertEqual(200, status)
        self.assertEqual({"confirmation": "code", "destination": "u***@example.com"}, body)
        self.assertEqual(
            [("sign_up", {"ClientId": "app-client", "Username": "user@example.com", "Password": "Secret1!"})],
            self.cognito.calls,
        )

    def test_signup_without_client_uses_configured_client(self):
        self.call("signup", login="user@example.com", password="Secret1!")

        self.assertEqual("cognito-client", self.cognito.calls[0][1]["ClientId"])

    def test_signup_cognito_error_message_is_passed_through(self):
        self.cognito.error = cognito_error("UserLambdaValidationException", "PreSignUp failed with error Domain not allowed.")

        status, body = self.call("signup", login="user@example.com", password="Secret1!")

        self.assertEqual(400, status)
        self.assertEqual({"message": "PreSignUp failed with error Domain not allowed."}, body)

    def test_cognito_limit_exceeded_is_429(self):
        self.cognito.error = cognito_error("LimitExceededException", "Attempt limit exceeded")

        status, body = self.call("signup/resend", login="user@example.com")

        self.assertEqual(429, status)
        self.assertEqual({"message": "Attempt limit exceeded"}, body)

    def test_signup_missing_fields_is_400(self):
        status, _ = self.call("signup", login="user@example.com")

        self.assertEqual(400, status)
        self.assertEqual([], self.cognito.calls)

    def test_signup_confirm_returns_status(self):
        status, body = self.call("signup/confirm", login="user@example.com", code="123456", clientId="app-client")

        self.assertEqual(200, status)
        self.assertEqual({"status": "confirmed"}, body)
        self.assertEqual(
            [("confirm_sign_up", {"ClientId": "app-client", "Username": "user@example.com", "ConfirmationCode": "123456"})],
            self.cognito.calls,
        )

    def test_signup_resend_returns_destination(self):
        status, body = self.call("signup/resend", login="user@example.com")

        self.assertEqual(200, status)
        self.assertEqual({"confirmation": "code", "destination": "u***@example.com"}, body)
        self.assertEqual("resend_confirmation_code", self.cognito.calls[0][0])

    def test_forgot_confirm_returns_status(self):
        status, body = self.call("forgot/confirm", login="user@example.com", code="654321", password="NewSecret1!")

        self.assertEqual(200, status)
        self.assertEqual({"status": "password-changed"}, body)
        self.assertEqual(
            [("confirm_forgot_password", {
                "ClientId": "cognito-client",
                "Username": "user@example.com",
                "ConfirmationCode": "654321",
                "Password": "NewSecret1!",
            })],
            self.cognito.calls,
        )


class FakeKeycloakAdmin:
    def __init__(self):
        self.users = [{"id": "kc-user", "email": "user@example.com"}]
        self.users_status = 200
        self.requests = []
        admin = self

        class Handler(BaseHTTPRequestHandler):
            def reply(self, status, payload=None):
                data = json.dumps(payload).encode() if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def read_body(self):
                return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

            def do_GET(self):
                admin.requests.append(("GET", self.path, self.headers["Authorization"], None))
                self.reply(admin.users_status, admin.users)

            def do_POST(self):
                admin.requests.append(("POST", self.path, None, urllib.parse.parse_qs(self.read_body())))
                self.reply(200, {"access_token": "admin-access", "expires_in": 60})

            def do_PUT(self):
                admin.requests.append(("PUT", self.path, self.headers["Authorization"], json.loads(self.read_body())))
                self.reply(204)

            def log_message(self, *_args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_port}/realms/main"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ForgotTest(unittest.TestCase):
    def setUp(self):
        self.admin = FakeKeycloakAdmin()
        self.cognito = FakeCognitoAccounts()
        self.original = (handler.CONFIG, handler.COGNITO_CLIENT)
        handler.CONFIG = dict(
            handler.CONFIG,
            keycloak_issuers=[self.admin.issuer],
            keycloak_admin_client_id="si-backend",
            keycloak_admin_client_secret="s3cret",
        )
        handler.COGNITO_CLIENT = self.cognito

    def tearDown(self):
        handler.CONFIG, handler.COGNITO_CLIENT = self.original
        self.admin.close()

    def forgot(self, login="user@example.com"):
        response = handler.lambda_handler(auth_event("forgot", login=login), None)
        return response["statusCode"], json.loads(response["body"])

    def test_forgot_keycloak_user_gets_link(self):
        status, body = self.forgot()

        self.assertEqual(200, status)
        self.assertEqual({"confirmation": "link"}, body)
        self.assertEqual([], self.cognito.calls)
        _, lookup_path, lookup_auth, _ = self.admin.requests[1]
        self.assertEqual("/admin/realms/main/users?email=user%40example.com&exact=true", lookup_path)
        self.assertEqual("Bearer admin-access", lookup_auth)
        self.assertEqual(
            ("PUT", "/admin/realms/main/users/kc-user/execute-actions-email", "Bearer admin-access", ["UPDATE_PASSWORD"]),
            self.admin.requests[2],
        )

    def test_forgot_unknown_keycloak_user_goes_to_cognito(self):
        self.admin.users = []

        status, body = self.forgot()

        self.assertEqual(200, status)
        self.assertEqual({"confirmation": "code", "destination": "u***@example.com"}, body)
        self.assertEqual([("forgot_password", {"ClientId": "cognito-client", "Username": "user@example.com"})], self.cognito.calls)

    def test_forgot_unknown_user_returns_cognito_error(self):
        self.admin.users = []
        self.cognito.error = cognito_error("UserNotFoundException", "Username/client id combination not found.")

        status, body = self.forgot()

        self.assertEqual(400, status)
        self.assertEqual({"message": "Username/client id combination not found."}, body)

    def test_forgot_falls_back_to_cognito_when_keycloak_admin_unavailable(self):
        self.admin.users_status = 500

        status, body = self.forgot()

        self.assertEqual(200, status)
        self.assertEqual("code", body["confirmation"])
        self.assertEqual(1, len(self.cognito.calls))

    def test_forgot_falls_back_to_cognito_without_admin_secret(self):
        handler.CONFIG = dict(handler.CONFIG, keycloak_admin_client_secret="")

        status, body = self.forgot()

        self.assertEqual(200, status)
        self.assertEqual("code", body["confirmation"])
        self.assertEqual([], self.admin.requests)

    def test_forgot_without_keycloak_issuers_only_cognito_is_used(self):
        handler.CONFIG = dict(handler.CONFIG, keycloak_issuers=[])

        status, _ = self.forgot()

        self.assertEqual(200, status)
        self.assertEqual([], self.admin.requests)
        self.assertEqual(1, len(self.cognito.calls))


class LogoutTest(unittest.TestCase):
    def setUp(self):
        self.keycloak = FakeKeycloak()
        self.issuer = f"{self.keycloak.base_url}/realms/main"
        self.cognito = FakeCognitoAccounts()
        self.original = (handler.CONFIG, handler.COGNITO_CLIENT)
        handler.CONFIG = dict(handler.CONFIG, keycloak_issuers=[self.issuer], keycloak_client_id="smileinspector")
        handler.COGNITO_CLIENT = self.cognito

    def tearDown(self):
        handler.CONFIG, handler.COGNITO_CLIENT = self.original
        self.keycloak.close()

    def logout(self, **body):
        response = handler.lambda_handler(auth_event("logout", **body), None)
        return response["statusCode"], json.loads(response["body"])

    def test_logout_keycloak_token_goes_to_issuer(self):
        token = keycloak_refresh_token(self.issuer)

        status, body = self.logout(refreshToken=token)

        self.assertEqual(200, status)
        self.assertEqual({"status": "signed-out"}, body)
        self.assertEqual([], self.cognito.calls)
        path, form = self.keycloak.requests[0]
        self.assertEqual("/realms/main/protocol/openid-connect/logout", path)
        self.assertEqual(["smileinspector"], form["client_id"])
        self.assertEqual([token], form["refresh_token"])

    def test_logout_keycloak_token_uses_the_client_that_issued_it(self):
        status, _ = self.logout(refreshToken=keycloak_refresh_token(self.issuer, azp="embedded-viewer"))

        self.assertEqual(200, status)
        _, form = self.keycloak.requests[0]
        self.assertEqual(["embedded-viewer"], form["client_id"])

    def test_logout_cognito_token_is_revoked(self):
        status, _ = self.logout(refreshToken="opaque-cognito-token", clientId="app-client")

        self.assertEqual(200, status)
        self.assertEqual([("revoke_token", {"Token": "opaque-cognito-token", "ClientId": "app-client"})], self.cognito.calls)
        self.assertEqual([], self.keycloak.requests)

    def test_logout_is_200_when_keycloak_fails(self):
        self.keycloak.status = 500

        status, body = self.logout(refreshToken=keycloak_refresh_token(self.issuer))

        self.assertEqual(200, status)
        self.assertEqual({"status": "signed-out"}, body)

    def test_logout_is_200_when_cognito_fails(self):
        self.cognito.error = cognito_error("UnauthorizedException", "Invalid token")

        status, _ = self.logout(refreshToken="opaque-cognito-token")

        self.assertEqual(200, status)

    def test_logout_with_unparseable_token_is_200(self):
        status, _ = self.logout(refreshToken="a.%%%.c")

        self.assertEqual(200, status)

    def test_logout_without_refresh_token_is_400(self):
        status, _ = self.logout()

        self.assertEqual(400, status)


class ParseIssuersTest(unittest.TestCase):
    def test_issuers_are_trimmed_and_lose_trailing_slashes(self):
        self.assertEqual(
            ["https://id.smileinspector.io/realms/main", "https://id.meshinspector.com/realms/main"],
            handler._parse_issuers(" https://id.smileinspector.io/realms/main/ ,https://id.meshinspector.com/realms/main,"),
        )


if __name__ == "__main__":
    unittest.main()
