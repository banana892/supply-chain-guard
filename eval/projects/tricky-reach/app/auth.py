from jose import jwt  # package python-jose, import name jose


def claims(token, key):
    return jwt.decode(token, key, algorithms=["HS256"])
