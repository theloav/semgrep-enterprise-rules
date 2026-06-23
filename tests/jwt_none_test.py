import jwt

SECRET = "supersecret"

# ruleid: jwt-none-algorithm
def decode_none(token):
    return jwt.decode(token, SECRET, algorithms=["none"])

# ruleid: jwt-none-algorithm
def decode_no_verify(token):
    return jwt.decode(token, options={"verify_signature": False})

# ruleid: jwt-hardcoded-secret
def encode_hardcoded(payload):
    return jwt.encode(payload, "my-secret-key-hardcoded", algorithm="HS256")

# ruleid: jwt-hardcoded-secret
def decode_hardcoded(token):
    return jwt.decode(token, "my-secret-key-hardcoded", algorithms=["HS256"])

# ruleid: jwt-decode-without-algorithms
def decode_no_alg(token, secret):
    return jwt.decode(token, secret)

# ok: jwt-none-algorithm
def decode_safe(token, secret):
    return jwt.decode(token, secret, algorithms=["HS256"])

# ok: jwt-hardcoded-secret
def encode_from_env(payload, secret):
    return jwt.encode(payload, secret, algorithm="HS256")
