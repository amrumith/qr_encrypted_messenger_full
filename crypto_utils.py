from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from datetime import datetime, timezone
import os, time, base64, json

KEYS_DIR = "keys"

def generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open(os.path.join(KEYS_DIR, "private_key.pem"), "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))

    with open(os.path.join(KEYS_DIR, "public_key.pem"), "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

def generate_session_token(public_key_pem):
    """
    Generate and encrypt a session token using a provided public key.
    
    Args:
        public_key_pem (bytes): The PEM-encoded public key to encrypt the token with
        
    Returns:
        str: Base64-encoded encrypted session token data
    """
    # Load the provided public key
    public_key = serialization.load_pem_public_key(public_key_pem)
    
    # Generate a random 32-byte session token
    session_token = os.urandom(32)
    
    # Create a payload with the token and timestamp
    payload = {
        "token": base64.b64encode(session_token).decode(),
        "created_at": time.time()
    }
    
    # Convert payload to bytes
    payload_bytes = json.dumps(payload).encode()
    
    # Encrypt the payload with RSA-OAEP
    encrypted_data = public_key.encrypt(
        payload_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # Return base64 encoded encrypted data
    return base64.b64encode(encrypted_data).decode()

def encrypt_message(message, expiry=60, recipient_public_key_pem=None):
    """
    Encrypt a message with an ephemeral AES key wrapped by an RSA public key.

    Args:
        message (str): Plaintext message
        expiry (int): Seconds until message expires
        recipient_public_key_pem (bytes|str|None): If provided, use this PEM public key;
            otherwise fall back to the app's default keys/ public key file.
    """
    if recipient_public_key_pem is not None:
        if isinstance(recipient_public_key_pem, str):
            recipient_public_key_pem = recipient_public_key_pem.encode()
        public_key = serialization.load_pem_public_key(recipient_public_key_pem)
    else:
        with open(os.path.join(KEYS_DIR, "public_key.pem"), "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())

    aes_key = AESGCM.generate_key(bit_length=128)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)

    payload = json.dumps({
        "msg": message,
        # Maintain legacy epoch for backward compatibility, but also include UTC ISO timestamp
        "ts": time.time(),
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        "exp": expiry
    }).encode()

    ciphertext = aesgcm.encrypt(nonce, payload, None)
    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    return base64.b64encode(json.dumps({
        "key": base64.b64encode(encrypted_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }).encode()).decode()

def decrypt_message(data_b64):
    with open(os.path.join(KEYS_DIR, "private_key.pem"), "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    data = json.loads(base64.b64decode(data_b64).decode())

    encrypted_key = base64.b64decode(data["key"])
    nonce = base64.b64decode(data["nonce"])
    ciphertext = base64.b64decode(data["ciphertext"])

    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    aesgcm = AESGCM(aes_key)
    payload = json.loads(aesgcm.decrypt(nonce, ciphertext, None).decode())

    # Prefer UTC-aware comparison if ts_utc present; else fallback to epoch seconds
    if "ts_utc" in payload:
        created_at = datetime.fromisoformat(payload["ts_utc"]).astimezone(timezone.utc)
        now_utc = datetime.now(timezone.utc)
        age_seconds = (now_utc - created_at).total_seconds()
    else:
        age_seconds = time.time() - payload["ts"]
    if age_seconds > payload["exp"]:
        raise Exception("Message expired")

    return payload["msg"]

def decrypt_message_with_private_key(data_b64, private_key_pem):
    """
    Decrypt a payload using a provided PEM-encoded private key.

    Args:
        data_b64 (str): Base64-encoded JSON with key, nonce, ciphertext
        private_key_pem (str|bytes): PEM encoded RSA private key

    Returns:
        str: Decrypted plaintext message
    """
    if isinstance(private_key_pem, str):
        private_key_pem = private_key_pem.encode()

    private_key = serialization.load_pem_private_key(private_key_pem, password=None)

    data = json.loads(base64.b64decode(data_b64).decode())

    encrypted_key = base64.b64decode(data["key"])
    nonce = base64.b64decode(data["nonce"])
    ciphertext = base64.b64decode(data["ciphertext"])

    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    aesgcm = AESGCM(aes_key)
    payload = json.loads(aesgcm.decrypt(nonce, ciphertext, None).decode())

    # Prefer UTC-aware comparison if ts_utc present; else fallback to epoch seconds
    if "ts_utc" in payload:
        created_at = datetime.fromisoformat(payload["ts_utc"]).astimezone(timezone.utc)
        now_utc = datetime.now(timezone.utc)
        age_seconds = (now_utc - created_at).total_seconds()
    else:
        age_seconds = time.time() - payload["ts"]
    if age_seconds > payload["exp"]:
        raise Exception("Message expired")

    return payload["msg"]
