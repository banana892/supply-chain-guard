import yaml


def test_loads():
    assert yaml.safe_load("a: 1") == {"a": 1}
