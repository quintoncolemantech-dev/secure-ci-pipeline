import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

import pytest
from app import hash_password, verify_password, ping_host, load_settings


def test_password_round_trip():
    salt, digest = hash_password("correct horse battery staple")
    assert verify_password("correct horse battery staple", salt, digest)


def test_wrong_password_rejected():
    salt, digest = hash_password("right")
    assert not verify_password("wrong", salt, digest)


def test_same_password_gets_different_salts():
    assert hash_password("same")[0] != hash_password("same")[0]


def test_ping_builds_list_command():
    assert ping_host("192.0.2.10") == ["ping", "-c", "1", "192.0.2.10"]


@pytest.mark.parametrize("attack", ["8.8.8.8; rm -rf /", "$(whoami)", "example.com && cat /etc/passwd"])
def test_ping_rejects_injection(attack):
    with pytest.raises(ValueError):
        ping_host(attack)


def test_settings_parse_json():
    assert load_settings('{"reminder_hours": 24}') == {"reminder_hours": 24}


def test_settings_reject_non_object():
    with pytest.raises(ValueError):
        load_settings("[1, 2, 3]")
