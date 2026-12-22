import random

from itsdangerous import Signer


def test_sign_roundtrip_flaky():
    signer = Signer("secret-key")
    value = random.choice([b"a", b"b"])
    assert signer.unsign(signer.sign(value)) == b"a"
