"""Lambda handler for auth proxy endpoints backed by Keycloak and Cognito."""
from __future__ import annotations

import base64
import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

LOGGER = logging.getLogger(__name__)
LOGGER.setLevel(logging.INFO)


class BadRequest(Exception):
    """Raised when the inbound request payload is invalid."""


class KeycloakRejected(Exception):
    pass


class KeycloakUnavailable(Exception):
    pass


class KeycloakPasswordPolicyViolation(Exception):
    pass


def _load_config() -> Dict[str, str]:
    client_id = os.getenv("COGNITO_CLIENT_ID")
    user_pool_id = os.getenv("COGNITO_USER_POOL_ID")
    if not client_id or not user_pool_id:
        missing = [name for name, value in (
            ("COGNITO_CLIENT_ID", client_id),
            ("COGNITO_USER_POOL_ID", user_pool_id),
        ) if not value]
        raise RuntimeError(f"Missing required environment variables: {', '.join(missing)}")
    return {
        "client_id": client_id,
        "user_pool_id": user_pool_id,
        "keycloak_issuers": _parse_issuers(os.getenv("KEYCLOAK_ISSUERS", "")),
        "keycloak_client_id": os.getenv("KEYCLOAK_CLIENT_ID") or "smileinspector",
        "keycloak_admin_client_id": os.getenv("KEYCLOAK_ADMIN_CLIENT_ID") or "si-backend",
        "keycloak_admin_client_secret": os.getenv("KEYCLOAK_ADMIN_CLIENT_SECRET", ""),
    }


def _parse_issuers(raw: str) -> List[str]:
    return [issuer.strip().rstrip("/") for issuer in raw.split(",") if issuer.strip()]


def _decode_body(event: Dict[str, Any]) -> Dict[str, Any]:
    raw_body = event.get("body") or "{}"
    if event.get("isBase64Encoded"):
        raw_body = base64.b64decode(raw_body)
    if isinstance(raw_body, bytes):
        raw_body = raw_body.decode("utf-8")
    try:
        return json.loads(raw_body or "{}")
    except json.JSONDecodeError as exc:
        raise BadRequest("Request body must be valid JSON") from exc


def _response(status: int, payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(payload),
    }


def _header(event: Dict[str, Any], name: str) -> str:
    return (event.get("headers") or {}).get(name) or ""


def _extract_access_token(event: Dict[str, Any]) -> str | None:
    auth = _header(event, "authorization")
    parts = auth.split()
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None


def _resolve_route(event: Dict[str, Any]) -> str:
    route_key = event.get("routeKey")
    if route_key:
        return route_key.upper()

    request_context = event.get("requestContext", {}).get("http", {})
    method = request_context.get("method", "").upper()
    path = request_context.get("path", "")
    if not method or not path:
        raise BadRequest("Unable to resolve request route")
    return f"{method} {path}".upper()


KEYCLOAK_TIMEOUT_SECONDS = 5
KEYCLOAK_LOGIN_SCOPE = "openid offline_access"
# si-cognito-federation checks passwords through this login: trying Keycloak first would loop back to it.
AUTH_PROVIDER_HEADER = "x-si-auth-provider"
CONFIG = _load_config()
COGNITO_CLIENT = boto3.client("cognito-idp")


def lambda_handler(event: Dict[str, Any], _context: Any) -> Dict[str, Any]:
    LOGGER.info("Received event: route=%s", event.get("routeKey"))
    try:
        route_key = _resolve_route(event)
        payload = _decode_body(event)
        if route_key == "POST /V1/AUTH/LOGIN":
            return _handle_auth(payload, cognito_only=_header(event, AUTH_PROVIDER_HEADER).lower() == "cognito")
        if route_key == "POST /V1/AUTH/REFRESH":
            return _handle_refresh(payload)
        if route_key == "POST /V1/AUTH/CHANGE-PASSWORD":
            return _handle_change_password(payload, _extract_access_token(event))
        if route_key == "POST /V1/AUTH/LOGOUT":
            return _handle_logout(payload)
        if route_key == "POST /V1/AUTH/SIGNUP":
            return _handle_signup(payload)
        if route_key == "POST /V1/AUTH/SIGNUP/CONFIRM":
            return _handle_signup_confirm(payload)
        if route_key == "POST /V1/AUTH/SIGNUP/RESEND":
            return _handle_signup_resend(payload)
        if route_key == "POST /V1/AUTH/FORGOT":
            return _handle_forgot(payload)
        if route_key == "POST /V1/AUTH/FORGOT/CONFIRM":
            return _handle_forgot_confirm(payload)
        return _response(404, {"message": "Not Found"})
    except BadRequest as exc:
        LOGGER.info("Bad request: %s", exc)
        return _response(400, {"message": str(exc)})
    except (ClientError,) as exc:  # boto3 raised errors not handled below
        LOGGER.exception("AWS client error")
        return _response(502, {"message": "Upstream error"})


def _handle_auth(payload: Dict[str, Any], cognito_only: bool = False) -> Dict[str, Any]:
    login = payload.get("login")
    password = payload.get("password")
    if not login or not password:
        raise BadRequest("Fields 'login' and 'password' are required")

    keycloak_unavailable = False
    for issuer in [] if cognito_only else _primary_issuer():
        try:
            return _response(200, _login_with_keycloak(issuer, login, password))
        except KeycloakRejected:
            LOGGER.info("Keycloak %s rejected credentials for user %s", issuer, login)
        except KeycloakUnavailable as exc:
            LOGGER.warning("Keycloak %s unavailable: %s", issuer, exc)
            keycloak_unavailable = True

    try:
        response = COGNITO_CLIENT.initiate_auth(
            ClientId=payload.get("clientId") or CONFIG["client_id"],
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": login, "PASSWORD": password},
        )
    except (COGNITO_CLIENT.exceptions.NotAuthorizedException, COGNITO_CLIENT.exceptions.UserNotFoundException):
        if keycloak_unavailable:
            return _response(502, {"message": "Upstream error"})
        LOGGER.info("Authentication failed for user %s", login)
        return _response(401, {"message": "Invalid credentials"})

    auth_result = response.get("AuthenticationResult") or {}
    return _response(200, _build_success_body(auth_result))


def _handle_refresh(payload: Dict[str, Any]) -> Dict[str, Any]:
    refresh_token = payload.get("refreshToken")
    if not refresh_token:
        raise BadRequest("Field 'refreshToken' is required")

    keycloak_unavailable = False
    issuer = _keycloak_issuer_for(refresh_token)
    if issuer:
        try:
            return _response(200, _refresh_with_keycloak(issuer, refresh_token))
        except KeycloakRejected:
            LOGGER.info("Keycloak rejected the refresh token, falling back to Cognito")
        except KeycloakUnavailable as exc:
            LOGGER.warning("Keycloak unavailable, falling back to Cognito: %s", exc)
            keycloak_unavailable = True

    try:
        response = COGNITO_CLIENT.initiate_auth(
            ClientId=payload.get("clientId") or CONFIG["client_id"],
            AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": refresh_token},
        )
    except COGNITO_CLIENT.exceptions.NotAuthorizedException:
        if keycloak_unavailable:
            return _response(502, {"message": "Upstream error"})
        LOGGER.info("Refresh token invalid")
        return _response(401, {"message": "Invalid refresh token"})
    except ClientError as exc:
        if keycloak_unavailable or not _is_cognito_client_mismatch(exc):
            raise
        LOGGER.info("Refresh token rejected by Keycloak and not usable with Cognito client: %s", exc)
        return _response(401, {"message": "Invalid refresh token"})

    auth_result = response.get("AuthenticationResult") or {}
    if "RefreshToken" not in auth_result:
        auth_result["RefreshToken"] = refresh_token
    return _response(200, _build_success_body(auth_result))


def _required(payload: Dict[str, Any], *names: str) -> List[str]:
    values = [payload.get(name) for name in names]
    if not all(values):
        raise BadRequest(f"Fields {', '.join(repr(name) for name in names)} are required")
    return values


def _cognito_client_id(payload: Dict[str, Any]) -> str:
    return payload.get("clientId") or CONFIG["client_id"]


def _cognito_error_response(exc: ClientError) -> Dict[str, Any]:
    error = getattr(exc, "response", {}).get("Error", {})
    message = error.get("Message") or "Request rejected"
    if error.get("Code") in ("LimitExceededException", "TooManyRequestsException"):
        return _response(429, {"message": message})
    return _response(400, {"message": message})


def _delivery_body(response: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "confirmation": "code",
        "destination": (response.get("CodeDeliveryDetails") or {}).get("Destination", ""),
    }


def _handle_logout(payload: Dict[str, Any]) -> Dict[str, Any]:
    (refresh_token,) = _required(payload, "refreshToken")
    token_issuer = (_unverified_claims(refresh_token).get("iss") or "").rstrip("/")
    try:
        if token_issuer in CONFIG["keycloak_issuers"]:
            _logout_with_keycloak(token_issuer, refresh_token)
        else:
            COGNITO_CLIENT.revoke_token(Token=refresh_token, ClientId=_cognito_client_id(payload))
    except (KeycloakRejected, KeycloakUnavailable, ClientError) as exc:
        LOGGER.warning("Logout in the IdP failed: %s", exc)
    return _response(200, {"status": "signed-out"})


def _logout_with_keycloak(issuer: str, refresh_token: str) -> None:
    request = urllib.request.Request(
        f"{issuer}/protocol/openid-connect/logout",
        data=urllib.parse.urlencode({"client_id": _keycloak_client_of(refresh_token), "refresh_token": refresh_token}).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=KEYCLOAK_TIMEOUT_SECONDS):
            pass
    except urllib.error.HTTPError as exc:
        exc.close()
        if 400 <= exc.code < 500:
            raise KeycloakRejected(f"HTTP {exc.code}") from exc
        raise KeycloakUnavailable(f"HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise KeycloakUnavailable(str(exc)) from exc


def _handle_signup(payload: Dict[str, Any]) -> Dict[str, Any]:
    login, password = _required(payload, "login", "password")
    try:
        response = COGNITO_CLIENT.sign_up(ClientId=_cognito_client_id(payload), Username=login, Password=password)
    except ClientError as exc:
        LOGGER.info("Cognito sign-up rejected for %s: %s", login, exc)
        return _cognito_error_response(exc)
    return _response(200, _delivery_body(response))


def _handle_signup_confirm(payload: Dict[str, Any]) -> Dict[str, Any]:
    login, code = _required(payload, "login", "code")
    try:
        COGNITO_CLIENT.confirm_sign_up(ClientId=_cognito_client_id(payload), Username=login, ConfirmationCode=code)
    except ClientError as exc:
        LOGGER.info("Cognito sign-up confirmation rejected for %s: %s", login, exc)
        return _cognito_error_response(exc)
    return _response(200, {"status": "confirmed"})


def _handle_signup_resend(payload: Dict[str, Any]) -> Dict[str, Any]:
    (login,) = _required(payload, "login")
    try:
        response = COGNITO_CLIENT.resend_confirmation_code(ClientId=_cognito_client_id(payload), Username=login)
    except ClientError as exc:
        LOGGER.info("Cognito resend code rejected for %s: %s", login, exc)
        return _cognito_error_response(exc)
    return _response(200, _delivery_body(response))


def _handle_forgot(payload: Dict[str, Any]) -> Dict[str, Any]:
    (login,) = _required(payload, "login")
    for issuer in _primary_issuer():
        try:
            if _send_keycloak_password_email(issuer, login):
                return _response(200, {"confirmation": "link"})
        except (KeycloakRejected, KeycloakUnavailable, KeyError, TypeError) as exc:
            LOGGER.warning("Keycloak %s password email failed, falling back: %r", issuer, exc)

    try:
        response = COGNITO_CLIENT.forgot_password(ClientId=_cognito_client_id(payload), Username=login)
    except ClientError as exc:
        LOGGER.info("Cognito forgot-password rejected for %s: %s", login, exc)
        return _cognito_error_response(exc)
    return _response(200, _delivery_body(response))


def _send_keycloak_password_email(issuer: str, email: str) -> bool:
    admin_token = _keycloak_admin_token(issuer)
    host, realm = issuer.rsplit("/realms/", 1)
    query = urllib.parse.urlencode({"email": email, "exact": "true"})
    users = _keycloak_json(host, f"/admin/realms/{realm}/users?{query}", admin_token)
    if not users:
        return False
    _keycloak_json(
        host,
        f"/admin/realms/{realm}/users/{urllib.parse.quote(users[0]['id'])}/execute-actions-email",
        admin_token,
        method="PUT",
        body=["UPDATE_PASSWORD"],
    )
    return True


def _handle_forgot_confirm(payload: Dict[str, Any]) -> Dict[str, Any]:
    login, code, password = _required(payload, "login", "code", "password")
    try:
        COGNITO_CLIENT.confirm_forgot_password(
            ClientId=_cognito_client_id(payload),
            Username=login,
            ConfirmationCode=code,
            Password=password,
        )
    except ClientError as exc:
        LOGGER.info("Cognito forgot-password confirmation rejected for %s: %s", login, exc)
        return _cognito_error_response(exc)
    return _response(200, {"status": "password-changed"})


def _is_cognito_client_mismatch(exc: ClientError) -> bool:
    code = getattr(exc, "response", {}).get("Error", {}).get("Code")
    return code in ("ResourceNotFoundException", "InvalidParameterException")


def _primary_issuer() -> List[str]:
    return CONFIG["keycloak_issuers"][:1]


def _keycloak_issuer_for(refresh_token: str) -> Optional[str]:
    issuers = CONFIG["keycloak_issuers"]
    if not issuers:
        return None
    token_issuer = (_unverified_claims(refresh_token).get("iss") or "").rstrip("/")
    return token_issuer if token_issuer in issuers else issuers[0]


def _keycloak_client_of(refresh_token: str) -> str:
    return _unverified_claims(refresh_token).get("azp") or CONFIG["keycloak_client_id"]


def _unverified_claims(token: str) -> Dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        segment = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(segment))
    except ValueError:
        return {}
    return claims if isinstance(claims, dict) else {}


def _login_with_keycloak(issuer: str, login: str, password: str) -> Dict[str, Any]:
    return _request_keycloak_tokens(issuer, {
        "grant_type": "password",
        "client_id": CONFIG["keycloak_client_id"],
        "username": login,
        "password": password,
        "scope": KEYCLOAK_LOGIN_SCOPE,
    })


def _refresh_with_keycloak(issuer: str, refresh_token: str) -> Dict[str, Any]:
    tokens = _request_keycloak_tokens(issuer, {
        "grant_type": "refresh_token",
        "client_id": _keycloak_client_of(refresh_token),
        "refresh_token": refresh_token,
    })
    # Keycloak rotates refresh tokens but keeps the old one valid: returning an offline one keeps Cognito's one token
    # for 30 days. An online one lives 30 minutes, so its holder needs the new one.
    if _unverified_claims(refresh_token).get("typ") == "Offline":
        tokens["refreshToken"] = refresh_token
    return tokens


def _request_keycloak_tokens(issuer: str, form: Dict[str, str]) -> Dict[str, Any]:
    request = urllib.request.Request(
        f"{issuer}/protocol/openid-connect/token",
        data=urllib.parse.urlencode(form).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=KEYCLOAK_TIMEOUT_SECONDS) as response:
            body = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        exc.close()
        if 400 <= exc.code < 500:
            raise KeycloakRejected(f"HTTP {exc.code}") from exc
        raise KeycloakUnavailable(f"HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise KeycloakUnavailable(str(exc)) from exc

    try:
        tokens = {
            "accessToken": body["access_token"],
            "refreshToken": body.get("refresh_token"),
            "expiresIn": int(body["expires_in"]),
        }
    except (KeyError, TypeError, ValueError) as exc:
        raise KeycloakUnavailable(f"Unexpected token response: {exc}") from exc
    if body.get("id_token"):
        tokens["idToken"] = body["id_token"]
    return tokens


def _handle_change_password(payload: Dict[str, Any], access_token: str | None) -> Dict[str, Any]:
    if not access_token:
        return _response(401, {"message": "Missing or invalid access token"})

    old_password = payload.get("oldPassword")
    new_password = payload.get("newPassword")
    if not old_password or not new_password:
        raise BadRequest("Fields 'oldPassword' and 'newPassword' are required")

    token_issuer = (_unverified_claims(access_token).get("iss") or "").rstrip("/")
    if token_issuer in CONFIG["keycloak_issuers"]:
        return _change_password_with_keycloak(token_issuer, access_token, old_password, new_password)

    try:
        COGNITO_CLIENT.change_password(
            PreviousPassword=old_password,
            ProposedPassword=new_password,
            AccessToken=access_token,
        )
    except COGNITO_CLIENT.exceptions.NotAuthorizedException as exc:
        LOGGER.info("Password change rejected: not authorized: %s", exc)
        return _response(401, {"message": "Invalid credentials"})
    except COGNITO_CLIENT.exceptions.InvalidPasswordException:
        LOGGER.info("Password change rejected: new password does not meet policy")
        return _response(400, {"message": "Password does not meet requirements"})
    except COGNITO_CLIENT.exceptions.LimitExceededException:
        LOGGER.info("Password change rejected: limit exceeded")
        return _response(429, {"message": "Too many requests"})

    return _response(200, {"message": "Password changed"})


def _change_password_with_keycloak(issuer: str, access_token: str, old_password: str, new_password: str) -> Dict[str, Any]:
    try:
        user = _keycloak_json(issuer, "/protocol/openid-connect/userinfo", access_token)
        user_id, username = user["sub"], user["preferred_username"]
    except KeycloakRejected:
        LOGGER.info("Keycloak password change rejected: access token not accepted")
        return _response(401, {"message": "Missing or invalid access token"})
    except (KeycloakUnavailable, KeyError, TypeError) as exc:
        LOGGER.warning("Keycloak userinfo failed: %r", exc)
        return _response(502, {"message": "Upstream error"})

    try:
        _login_with_keycloak(issuer, username, old_password)
    except KeycloakRejected:
        LOGGER.info("Keycloak password change rejected: wrong old password for %s", user_id)
        return _response(401, {"message": "Invalid credentials"})
    except KeycloakUnavailable as exc:
        LOGGER.warning("Keycloak old password check failed: %s", exc)
        return _response(502, {"message": "Upstream error"})

    try:
        _reset_keycloak_password(issuer, user_id, new_password)
    except KeycloakPasswordPolicyViolation:
        LOGGER.info("Keycloak password change rejected: new password does not meet policy")
        return _response(400, {"message": "Password does not meet requirements"})
    except (KeycloakRejected, KeycloakUnavailable) as exc:
        LOGGER.error("Keycloak password reset failed: %s", exc)
        return _response(502, {"message": "Upstream error"})

    return _response(200, {"message": "Password changed"})


def _keycloak_admin_token(issuer: str) -> str:
    if not CONFIG["keycloak_admin_client_secret"]:
        raise KeycloakUnavailable("KEYCLOAK_ADMIN_CLIENT_SECRET is not configured")
    return _request_keycloak_tokens(issuer, {
        "grant_type": "client_credentials",
        "client_id": CONFIG["keycloak_admin_client_id"],
        "client_secret": CONFIG["keycloak_admin_client_secret"],
    })["accessToken"]


def _reset_keycloak_password(issuer: str, user_id: str, new_password: str) -> None:
    admin_token = _keycloak_admin_token(issuer)
    host, realm = issuer.rsplit("/realms/", 1)
    try:
        _keycloak_json(
            host,
            f"/admin/realms/{realm}/users/{urllib.parse.quote(user_id)}/reset-password",
            admin_token,
            method="PUT",
            body={"type": "password", "value": new_password, "temporary": False},
        )
    except KeycloakRejected as exc:
        if exc.args == ("HTTP 400",):
            raise KeycloakPasswordPolicyViolation() from exc
        raise


def _keycloak_json(base_url: str, path: str, bearer: str, method: str = "GET", body: Any = None) -> Any:
    headers = {"Authorization": f"Bearer {bearer}", "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=KEYCLOAK_TIMEOUT_SECONDS) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        exc.close()
        if 400 <= exc.code < 500:
            raise KeycloakRejected(f"HTTP {exc.code}") from exc
        raise KeycloakUnavailable(f"HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise KeycloakUnavailable(str(exc)) from exc
    try:
        return json.loads(raw) if raw else None
    except ValueError as exc:
        raise KeycloakUnavailable(f"Unexpected Keycloak response: {exc}") from exc


def _build_success_body(auth_result: Dict[str, Any]) -> Dict[str, Any]:
    try:
        access_token = auth_result["AccessToken"]
        refresh_token = auth_result["RefreshToken"]
        expires_in = int(auth_result["ExpiresIn"])
    except KeyError as exc:
        LOGGER.error("Cognito response missing expected key: %s", exc)
        raise BadRequest("Authentication result missing required fields") from exc

    tokens = {
        "accessToken": access_token,
        "refreshToken": refresh_token,
        "expiresIn": expires_in,
    }
    if auth_result.get("IdToken"):
        tokens["idToken"] = auth_result["IdToken"]
    return tokens
