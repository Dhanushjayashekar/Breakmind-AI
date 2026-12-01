"""Verify signed IAP identity; never trust unsigned identity headers."""
from functools import lru_cache

@lru_cache(maxsize=1)
def keys():
    from jwt import PyJWKClient
    return PyJWKClient('https://www.gstatic.com/iap/verify/public_key-jwk', timeout=5)

def verify_iap(assertion, audience):
    import jwt
    if not assertion or len(assertion)>8192: raise ValueError('Invalid assertion')
    key=keys().get_signing_key_from_jwt(assertion)
    claims=jwt.decode(assertion,key.key,algorithms=['ES256'],audience=audience,
        issuer='https://cloud.google.com/iap',options={'require':['exp','iat','sub','aud','iss']})
    if not isinstance(claims['sub'],str) or not claims['sub']: raise ValueError('Invalid subject')
    return claims['sub']
