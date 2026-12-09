from cryptography.fernet import Fernet, InvalidToken
from app.core.config import settings

def _fernet():
    key = settings.vault_encryption_key.strip()
    if not key or key == "REPLACE_WITH_FERNET_KEY":
        raise RuntimeError("VAULT_ENCRYPTION_KEY is missing. Generate one with Fernet.generate_key().")
    try:
        return Fernet(key.encode())
    except Exception as exc:
        raise RuntimeError("VAULT_ENCRYPTION_KEY is invalid. Generate a valid Fernet key.") from exc

def encrypt_secret(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()

def decrypt_secret(value: str) -> str:
    try:
        return _fernet().decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("Secret cannot be decrypted; verify the configured vault key.") from exc
