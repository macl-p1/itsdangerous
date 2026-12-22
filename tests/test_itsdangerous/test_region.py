import os


def test_region_is_configured():
    assert os.environ["ITSDANGEROUS_REGION"] == "eu"
