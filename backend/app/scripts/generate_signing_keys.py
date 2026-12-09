"""Create the key pair that lets Food Atlas trust SecureAccess' admin decisions.

    python -m app.scripts.generate_signing_keys

Prints two lines:
  * ADMIN_SIGNING_PRIVATE_KEY  -> SecureAccess ONLY (a secret: treat like a password,
    keep it out of Git, paste it into the host's environment settings).
  * SECUREACCESS_PUBLIC_KEY    -> Food Atlas (not secret; it can only VERIFY tokens).
If the private key ever leaks, run this again and replace both values.
"""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def one_line(pem: bytes) -> str:
    return pem.decode().strip().replace("\n", "\\n")


def main() -> None:
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    print("\n# ---- SecureAccess backend (.env / host settings) - KEEP SECRET ----")
    print(f'ADMIN_SIGNING_PRIVATE_KEY="{one_line(private)}"')
    print("\n# ---- Food Atlas backend (.env / host settings) - not secret ----")
    print(f'SECUREACCESS_PUBLIC_KEY="{one_line(public)}"\n')


if __name__ == "__main__":
    main()
