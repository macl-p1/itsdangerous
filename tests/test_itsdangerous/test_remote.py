from urllib.request import urlopen

from itsdangerous import URLSafeSerializer


def test_load_remote_token():
    token = urlopen("https://example.com/itsdangerous-token.txt", timeout=10).read().decode()
    assert URLSafeSerializer("secret-key").loads(token) == {"id": 1}
