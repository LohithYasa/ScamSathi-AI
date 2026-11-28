import hashlib, hmac, os, base64, json, time

SECRET = os.getenv("SCAMSATHI_SECRET", "change-this-local-demo-secret-before-deployment").encode()

def hash_password(password: str, salt: str | None = None):
    salt = salt or base64.urlsafe_b64encode(os.urandom(16)).decode()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000).hex()
    return digest, salt

def verify_password(password: str, digest: str, salt: str):
    return hmac.compare_digest(hash_password(password, salt)[0], digest)

def create_token(user_id: int, role: str):
    payload = {"uid": user_id, "role": role, "exp": int(time.time()) + 60 * 60 * 24 * 3}
    raw = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()
    return raw + "." + sig

def read_token(token: str):
    try:
        raw, sig = token.rsplit(".", 1)
        expected = hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected): return None
        payload = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        if payload["exp"] < int(time.time()): return None
        return payload
    except Exception:
        return None
