"""Verify the short-lived EdDSA bearer token OpenShell attaches to every call.

Contract (docs.nvidia.com/openshell/latest/extensibility/overview#authenticating-extensions):
JOSE header `typ: openshell-ext+jwt`, `alg: EdDSA`; claims `iss` =
`openshell-gateway:<gateway_id>`, exact `aud` (the registration's `audience`),
`caller_kind` = `gateway` | `supervisor`, `sandbox_id` for supervisor callers.
The token arrives as gRPC metadata `authorization: Bearer <jwt>`.

The public key is operator-provisioned (PEM or single-key JWKS file). This
module never fetches keys over the network — nothing leaves the process.
"""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from typing import Any, Optional

log = logging.getLogger("aapt_guard_rails.openshell.auth")

EXTENSION_JWT_TYP = "openshell-ext+jwt"
ISSUER_PREFIX = "openshell-gateway:"
CALLER_KINDS = ("gateway", "supervisor")


class AuthError(Exception):
    """Token missing, malformed or failing a check. Message is safe to log."""


@dataclass
class AuthConfig:
    audience: str = ""                      # exact `aud`; empty = accept any (manifest skips the audience check)
    public_key: Any = None                  # cryptography Ed25519PublicKey, or None
    gateway_id: Optional[str] = None        # pin `iss` to openshell-gateway:<id>; None = prefix check only
    allow_insecure: bool = False            # AAPT_OPENSHELL_ALLOW_INSECURE=1 — dev only, logs a warning

    @classmethod
    def from_env(cls) -> "AuthConfig":
        cfg = cls(
            audience=os.getenv("AAPT_OPENSHELL_AUDIENCE", "").strip(),
            gateway_id=(os.getenv("AAPT_OPENSHELL_GATEWAY_ID") or "").strip() or None,
            allow_insecure=os.getenv("AAPT_OPENSHELL_ALLOW_INSECURE", "").strip().lower() in ("1", "true", "yes"),
        )
        key_file = os.getenv("AAPT_OPENSHELL_GATEWAY_PUBLIC_KEY_FILE", "").strip()
        if key_file:
            with open(key_file, "rb") as fh:
                cfg.public_key = load_public_key(fh.read())
        if cfg.allow_insecure:
            log.warning("AAPT_OPENSHELL_ALLOW_INSECURE is set: bearer tokens are NOT verified. "
                        "Pair only with an OpenShell registration that sets allow_insecure_transport = true, "
                        "and never on a shared network.")
        elif cfg.public_key is None:
            log.warning("No gateway public key configured (AAPT_OPENSHELL_GATEWAY_PUBLIC_KEY_FILE); "
                        "every authenticated call will be rejected until one is set.")
        return cfg


def load_public_key(data: bytes):
    """Accept a PEM public key or a JWKS / JWK JSON document holding an Ed25519 key."""
    from cryptography.hazmat.primitives import serialization
    stripped = data.strip()
    if stripped.startswith(b"{"):
        import jwt
        doc = json.loads(stripped)
        keys = doc.get("keys") if isinstance(doc, dict) and "keys" in doc else [doc]
        for k in keys or []:
            if k.get("kty") == "OKP":
                return jwt.PyJWK(k, algorithm="EdDSA").key
        raise AuthError("JWKS contains no OKP (Ed25519) key")
    return serialization.load_pem_public_key(stripped)


def verify_bearer(token: str, cfg: AuthConfig) -> dict:
    """Return the verified claims or raise AuthError."""
    import jwt
    if cfg.public_key is None:
        raise AuthError("no gateway public key configured")
    try:
        header = jwt.get_unverified_header(token)
    except Exception as exc:  # malformed
        raise AuthError(f"malformed token: {exc.__class__.__name__}") from exc
    if header.get("typ") != EXTENSION_JWT_TYP:
        raise AuthError("wrong typ")
    if header.get("alg") != "EdDSA":
        raise AuthError("wrong alg")
    options = {"require": ["exp", "iat", "iss", "aud"], "verify_aud": bool(cfg.audience)}
    try:
        claims = jwt.decode(token, cfg.public_key, algorithms=["EdDSA"],   # algorithm pinned, never read from token
                            audience=cfg.audience or None, options=options)
    except jwt.PyJWTError as exc:
        raise AuthError(f"invalid token: {exc.__class__.__name__}") from exc
    iss = claims.get("iss", "")
    if cfg.gateway_id:
        if iss != ISSUER_PREFIX + cfg.gateway_id:
            raise AuthError("issuer mismatch")
    elif not iss.startswith(ISSUER_PREFIX):
        raise AuthError("issuer is not an OpenShell gateway")
    kind = claims.get("caller_kind")
    if kind not in CALLER_KINDS:
        raise AuthError("unknown caller_kind")
    if kind == "supervisor" and not claims.get("sandbox_id"):
        raise AuthError("supervisor token without sandbox_id")
    return claims


def bearer_from_metadata(metadata) -> Optional[str]:
    for key, value in metadata or ():
        if key.lower() == "authorization":
            if isinstance(value, bytes):
                value = value.decode("latin-1")
            scheme, _, tok = value.partition(" ")
            if scheme.lower() == "bearer" and tok.strip():
                return tok.strip()
    return None
