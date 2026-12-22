"""Symmetric encryption for stored SSH credentials (Fernet; key derived from APP_SECRET_KEY via SHA-256)."""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from .config import settings


class CryptoError(Exception):
    pass


def _fernet() -> Fernet:
    if not settings.app_secret_key:
        raise CryptoError("APP_SECRET_KEY is not set. Add it to .env (e.g. `openssl rand -hex 32`) and restart.")
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(settings.app_secret_key.encode()).digest()))


def encrypt(plain: str) -> str:
    return _fernet().encrypt(plain.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        raise CryptoError("Stored SSH secret cannot be decrypted (APP_SECRET_KEY changed?). Re-enter the secret.") from None
