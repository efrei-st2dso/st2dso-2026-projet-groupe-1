import base64
import hashlib
import hmac
import json
import os
import secrets
from functools import cache
from urllib.parse import urlencode

import boto3
import httpx
import jwt
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from itsdangerous import BadData, URLSafeTimedSerializer

from .storage import CONFIG

SESSION = "__Host-portelune"
FLOW = "__Host-portelune-login"
SESSION_AGE = 900


@cache
def settings():
    value = boto3.client("ssm", config=CONFIG).get_parameter(
        Name=os.environ["AUTH_PARAMETER"]
    )["Parameter"]["Value"]
    return json.loads(value)


def codec(purpose):
    return URLSafeTimedSerializer(os.environ["SESSION_KEY"], salt=purpose)


def set_cookie(response, name, value, age):
    response.set_cookie(
        name, value, max_age=age, secure=True, httponly=True, samesite="lax", path="/"
    )


def current_agent(request: Request):
    value = request.cookies.get(SESSION)
    if value:
        try:
            return codec(SESSION).loads(value, max_age=SESSION_AGE)
        except BadData:
            pass
    raise HTTPException(401, "Connexion requise")


def require_origin(request: Request):
    if request.headers.get("origin") != settings()["origin"]:
        raise HTTPException(403, "Origine refusée")


def login():
    cfg = settings()
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    query = urlencode(
        {
            "client_id": cfg["client_id"],
            "redirect_uri": cfg["origin"] + "/auth/callback",
            "response_type": "code",
            "scope": "openid",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    response = RedirectResponse(cfg["domain"] + "/oauth2/authorize?" + query)
    set_cookie(response, FLOW, codec(FLOW).dumps([state, nonce, verifier]), 300)
    return response


@cache
def jwks(issuer):
    return jwt.PyJWKClient(issuer + "/.well-known/jwks.json", timeout=5)


def callback(request: Request, code: str | None = None, state: str | None = None):
    cfg = settings()
    try:
        expected, nonce, verifier = codec(FLOW).loads(
            request.cookies.get(FLOW, ""), max_age=300
        )
        if (
            not code
            or not state
            or not hmac.compare_digest(state.encode(), expected.encode())
        ):
            raise ValueError
        tokens = (
            httpx.post(
                cfg["domain"] + "/oauth2/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": cfg["client_id"],
                    "redirect_uri": cfg["origin"] + "/auth/callback",
                    "code": code,
                    "code_verifier": verifier,
                },
                timeout=5,
            )
            .raise_for_status()
            .json()
        )
        token = tokens["id_token"]
        claims = jwt.decode(
            token,
            jwks(cfg["issuer"]).get_signing_key_from_jwt(token).key,
            algorithms=["RS256"],
            issuer=cfg["issuer"],
            audience=cfg["client_id"],
            options={"require": ["sub", "exp", "iat", "nonce", "token_use"]},
        )
        if claims["nonce"] != nonce or claims["token_use"] != "id":
            raise ValueError
    except (BadData, ValueError, KeyError, httpx.HTTPError, jwt.PyJWTError):
        return RedirectResponse("/?login=refusee", status_code=303)
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(FLOW, secure=True, httponly=True)
    set_cookie(response, SESSION, codec(SESSION).dumps(claims["sub"]), SESSION_AGE)
    return response


def logout():
    cfg = settings()
    query = urlencode(
        {"client_id": cfg["client_id"], "logout_uri": cfg["origin"] + "/"}
    )
    response = JSONResponse({"redirect": cfg["domain"] + "/logout?" + query})
    response.delete_cookie(SESSION, secure=True, httponly=True)
    return response
