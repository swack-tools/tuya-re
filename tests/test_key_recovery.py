import hashlib
import json

from tuya_re import crypto
from tuya_re import key_recovery as kr
from tuya_re import lan_protocol as lp
from tuya_re.const import UDP_KEY_SEED, LanCommand


def test_iter_json_objects_splits_concatenated_frames():
    raw = b'{"dps":{"1":true},"7":"89436800dc1685600848"}{"id":"x","7":"abc"}junk'
    objs = kr.iter_json_objects(raw)
    assert len(objs) == 2
    assert objs[0]["7"] == "89436800dc1685600848"
    assert objs[1]["7"] == "abc"


def test_iter_json_objects_nested_and_empty():
    assert kr.iter_json_objects(b'{"a":{"b":{"c":1}},"7":"k"}') == [
        {"a": {"b": {"c": 1}}, "7": "k"}
    ]
    assert kr.iter_json_objects(b"") == []
    assert kr.iter_json_objects(b"no json here") == []


def test_iter_json_objects_skips_malformed_chunk():
    assert kr.iter_json_objects(b'{"a":1} {bad} {"7":"k"}') == [{"a": 1}, {"7": "k"}]


def test_probe_uses_discovery_and_tcp_key(monkeypatch):
    info = {
        "id": "6c437171051005851299",
        "uuid": "89436800dc1685600848",
        "model": "TS001F",
        "nw": {"ip": "192.168.1.42", "proto_ver": 2},
        "version": "3.3",
    }
    monkeypatch.setattr(kr, "_udp_discovery", lambda ip, timeout=6.0: info)
    monkeypatch.setattr(
        kr, "read_local_key", lambda ip, port=6668, timeout=6.0: "89436800dc1685600848"
    )
    dev = kr.probe("192.168.1.42")
    assert dev["id"] == "6c437171051005851299"
    assert dev["uuid"] == "89436800dc1685600848"
    assert dev["model"] == "TS001F"
    assert dev["ip"] == "192.168.1.42"
    assert dev["version"] == "3.3"
    assert dev["key"] == "89436800dc1685600848"


def test_probe_falls_back_to_uuid_when_no_field_7(monkeypatch):
    info = {"id": "dev1", "uuid": "89436800aabbccddee", "nw": {"ip": "192.168.1.9"}}
    monkeypatch.setattr(kr, "_udp_discovery", lambda ip, timeout=6.0: info)
    monkeypatch.setattr(kr, "read_local_key", lambda *a, **k: "")
    assert kr.probe("192.168.1.9")["key"] == "89436800aabbccddee"


def test_probe_keeps_supplied_device_id_when_discovery_silent(monkeypatch):
    monkeypatch.setattr(kr, "_udp_discovery", lambda ip, timeout=6.0: {})
    monkeypatch.setattr(kr, "read_local_key", lambda *a, **k: "")
    dev = kr.probe("192.168.1.9", "given-id")
    assert dev["id"] == "given-id"
    assert dev["key"] == ""


def test_probe_survives_socket_errors(monkeypatch):
    def boom(*a, **k):
        raise OSError("timed out")

    monkeypatch.setattr(kr, "_udp_discovery", boom)
    monkeypatch.setattr(kr, "read_local_key", boom)
    assert kr.probe("192.168.1.9", "d") == {
        "id": "d",
        "uuid": "",
        "model": "",
        "ip": "192.168.1.9",
        "version": "",
        "key": "",
    }


def test_udp_discovery_builds_json_packet(monkeypatch):
    sent = {}

    class Sock:
        def settimeout(self, t):
            sent["timeout"] = t

        def sendto(self, data, addr):
            sent["data"] = json.loads(data)
            sent["addr"] = addr

        def recvfrom(self, n):
            return (
                json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "result": {"id": "abc", "uuid": "u"}}
                ).encode(),
                ("192.168.1.9", 6668),
            )

        def close(self):
            sent["closed"] = True

    monkeypatch.setattr(kr.socket, "socket", lambda *a, **k: Sock())
    assert kr._udp_discovery("192.168.1.9") == {"id": "abc", "uuid": "u"}
    assert sent["addr"] == ("192.168.1.9", 6668)
    assert sent["data"] == {
        "method": "discovery",
        "jsonrpc": "2.0",
        "params": {"from": 1},
        "id": 1,
    }
    assert sent["closed"] is True


def test_watch_decodes_plain_and_encrypted_broadcasts(monkeypatch):
    plain = {"gwId": "dev1", "ip": "192.168.1.200", "version": "3.3", "uuid": "u1"}
    enc_body = crypto.aes_ecb_encrypt(
        hashlib.md5(UDP_KEY_SEED).digest(),
        json.dumps(
            {"gwId": "dev2", "ip": "192.168.1.199", "version": "3.4", "7": "k2"}
        ).encode(),
    )
    frames = [
        lp.pack_frame(0, LanCommand.UDP, json.dumps(plain).encode(), retcode=0),
        lp.pack_frame(0, LanCommand.UDP, enc_body, retcode=0),
    ]

    class Sock:
        def __init__(self):
            self.n = 0

        def setsockopt(self, *a):
            pass

        def settimeout(self, t):
            pass

        def bind(self, addr):
            pass

        def recvfrom(self, n):
            if self.n >= len(frames):
                raise TimeoutError
            self.n += 1
            return frames[self.n - 1], ("192.168.1.9", 6666)

        def close(self):
            pass

    monkeypatch.setattr(kr.socket, "socket", lambda *a, **k: Sock())
    devices = {d["id"]: d for d in kr.watch(timeout=1)}
    assert devices["dev1"]["ip"] == "192.168.1.200"
    assert devices["dev1"]["key"] == "u1"  # uuid fallback
    assert devices["dev2"]["version"] == "3.4"
    assert devices["dev2"]["key"] == "k2"  # `7` wins over uuid


def test_watch_ignores_garbage_and_returns_empty(monkeypatch):
    class Sock:
        def setsockopt(self, *a):
            pass

        def settimeout(self, t):
            pass

        def bind(self, addr):
            pass

        def recvfrom(self, n):
            raise TimeoutError

        def close(self):
            pass

    monkeypatch.setattr(kr.socket, "socket", lambda *a, **k: Sock())
    assert kr.watch(timeout=1) == []


def test_merge_devices_prefers_cloud_then_lan():
    lan = [{"id": "d1", "uuid": "", "ip": "192.168.1.199", "version": "3.4", "key": ""}]
    cloud = [{"id": "d1", "uuid": "c9d8aa08609cca00", "key": "vl'cxte!NNH<bKIg"}]
    merged = kr.merge_devices(lan, cloud)[0]
    assert merged["uuid"] == "c9d8aa08609cca00"  # cloud wins
    assert merged["key"] == "vl'cxte!NNH<bKIg"  # cloud wins
    assert merged["ip"] == "192.168.1.199"  # LAN-only
    assert merged["version"] == "3.4"  # LAN-only


def test_merge_devices_keeps_single_source_records():
    merged = kr.merge_devices(
        [{"id": "a", "ip": "10.0.0.1"}], [{"id": "b", "key": "k"}]
    )
    ids = {d["id"] for d in merged}
    assert ids == {"a", "b"}


def test_merge_devices_drops_blank_fields():
    merged = kr.merge_devices([{"id": "a", "ip": ""}], [{"id": "a", "name": ""}])[0]
    assert merged["id"] == "a"
    assert "ip" not in merged
    assert "name" not in merged


def test_cloud_devices_calls_both_endpoints(monkeypatch):
    calls = []

    def fake_get(url, headers):
        calls.append((url, headers))
        if url.endswith("/v1.0/devices"):
            return {"list": [{"id": "dev1"}]}
        return {"uuid": "u1", "local_key": "k1", "name": "Plug", "sub": False}

    monkeypatch.setattr(kr, "_cloud_get", fake_get)
    out = kr.cloud_devices("tok")
    assert out[0]["id"] == "dev1"
    assert out[0]["key"] == "k1"
    assert out[0]["uuid"] == "u1"
    assert calls[0][1]["t"] == "tok"


def test_cloud_get_raises_on_unsuccessful_body(monkeypatch):
    class Resp:
        def read(self):
            return b'{"success": false, "code": 28841002, "msg": "expired"}'

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(kr.urllib.request, "urlopen", lambda *a, **k: Resp())
    try:
        kr._cloud_get("https://x/v1.0/devices", {})
    except RuntimeError as e:
        assert "expired" in str(e)
    else:  # pragma: no cover
        raise AssertionError("expected RuntimeError")
