import uuid

import pytest

from openconnect_saml import authenticator


def test_device_id_is_created_once_and_reused(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))

    first = authenticator._get_or_create_device_id()
    second = authenticator._get_or_create_device_id()

    assert second == first
    assert str(uuid.UUID(first)) == first
    assert (tmp_path / "openconnect-saml" / "device-id").read_text() == first


def test_invalid_device_id_is_replaced(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    path = tmp_path / "openconnect-saml" / "device-id"
    path.parent.mkdir()
    path.write_bytes(b"\xffnot-a-uuid")

    device_id = authenticator._get_or_create_device_id()

    assert str(uuid.UUID(device_id)) == device_id
    assert path.read_text() == device_id


def test_unwritable_state_directory_uses_ephemeral_id(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))

    def deny_mkdir(*args, **kwargs):
        raise OSError("read-only state directory")

    monkeypatch.setattr(authenticator.Path, "mkdir", deny_mkdir)

    device_id = authenticator._get_or_create_device_id()

    assert str(uuid.UUID(device_id)) == device_id


@pytest.mark.parametrize(
    ("sys_platform", "maxsize", "expected"),
    [
        ("win32", 2**63 - 1, "win"),
        ("darwin", 2**63 - 1, "mac-intel"),
        ("linux", 2**63 - 1, "linux-64"),
        ("linux", 2**31 - 1, "linux"),
    ],
)
def test_device_platform(monkeypatch, sys_platform, maxsize, expected):
    monkeypatch.setattr(authenticator.sys, "platform", sys_platform)
    monkeypatch.setattr(authenticator.sys, "maxsize", maxsize)

    assert authenticator._device_platform() == expected
