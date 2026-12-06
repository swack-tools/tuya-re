"""Recover Tuya device credentials from the LAN, with and without the cloud.

Three sources, cheapest first:

* UDP 6666/6667 broadcast — the device pushes its info packet unsolicited.
  Payload is AES-ECB with a global key, ``md5(b"yGAdlopoPVldABfn")``, and
  carries `gwId` (the device id), `ip`, `version`, `productKey`. No `"7"`
  field and no uuid, so the `local_key` is *not* in the broadcast.
* TCP 6668 frames — the `status` / `heart` JSON bodies carry the key in the
  short field ``"7"``. Older 3.3 bridges do emit it; the 3.4 units tested here
  close the socket without answering, so treat this as best-effort.
* The Tuya cloud OpenAPI — the only source that always has the key. One
  `access_token` covers every device on the account: `token_info` lists the
  uuids, `devices/{id}` gives `local_key`, `category`, `node_id`.

Everything here is stdlib-only and synchronous so it can be used from the CLI
and from tests without an event loop.
"""

import hashlib
import json
import socket
import urllib.request

from . import crypto
from .const import TUYA_TCP_PORT, UDP_KEY_SEED, UDP_PORTS

DISCOVERY_TIMEOUT = 6.0
TCP_TIMEOUT = 6.0
CLOUD_TIMEOUT = 10.0

UDP_KEY = hashlib.md5(UDP_KEY_SEED, usedforsecurity=False).digest()


def _udp_discovery(ip: str, timeout: float = DISCOVERY_TIMEOUT) -> dict:
    """Send the JSON discovery packet to UDP 6668 and return the `result` dict."""
    packet = {"method": "discovery", "jsonrpc": "2.0", "params": {"from": 1}, "id": 1}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(json.dumps(packet).encode(), (ip, 6668))
        raw, _ = sock.recvfrom(8192)
    finally:
        sock.close()
    data = json.loads(raw.decode("utf-8", "replace"))
    result = data.get("result") or {}
    return result if isinstance(result, dict) else {}


def iter_json_objects(raw: bytes) -> list[dict]:
    """Split a concatenated TCP byte stream into top-level JSON objects."""
    text = raw.decode("utf-8", "replace")
    objects: list[dict] = []
    depth = 0
    start = -1
    for idx, ch in enumerate(text):
        if ch == "{":
            if depth == 0:
                start = idx
            depth += 1
        elif ch == "}":
            if depth == 0:
                continue
            depth -= 1
            if depth == 0 and start >= 0:
                chunk = text[start : idx + 1]
                try:
                    objects.append(json.loads(chunk))
                except json.JSONDecodeError:
                    pass
                start = -1
    return objects


def read_local_key(
    ip: str, port: int = TUYA_TCP_PORT, timeout: float = TCP_TIMEOUT
) -> str:
    """Return the `local_key` from field ``"7"`` of the device's TCP frames."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    chunks: list[bytes] = []
    key = ""
    try:
        sock.connect((ip, port))
        while True:
            try:
                part = sock.recv(4096)
            except TimeoutError:
                break
            if not part:
                break
            chunks.append(part)
            for obj in iter_json_objects(b"".join(chunks)):
                value = obj.get("7")
                if isinstance(value, str) and value:
                    key = value
    finally:
        sock.close()
    return key


def probe(ip: str, device_id: str = "") -> dict:
    """Return `{id, uuid, model, ip, version, key}` for one LAN device.

    `device_id` fills the id when UDP discovery stays silent. The key falls
    back to the `uuid` when the frames carry no ``"7"`` field, which is what
    several TS001F-style bridges do.
    """
    info: dict = {}
    for _port in (*UDP_PORTS, 6668):
        try:
            info = _udp_discovery(ip, timeout=2.0)
        except OSError:
            info = {}
        if info:
            break
    nw = info.get("nw") or {}
    device = {
        "id": info.get("id") or info.get("gwId") or device_id,
        "uuid": info.get("uuid", ""),
        "model": info.get("model", ""),
        "ip": nw.get("ip") or info.get("ip") or ip,
        "version": str(info.get("version") or nw.get("proto_ver") or ""),
        "key": "",
    }
    try:
        key = read_local_key(ip)
    except OSError:
        key = ""
    device["key"] = key or device["uuid"]
    return device


def _decode_broadcast(raw: bytes) -> dict:
    """Decode one UDP broadcast datagram into its info dict."""
    from . import lan_protocol

    try:
        payload = lan_protocol.unpack_frame(raw).payload
    except lan_protocol.LanFrameError:
        payload = raw
    if payload[:4] == b"\x00\x00\x00\x00":  # 4-byte zero retcode prefix
        payload = payload[4:]
    try:
        if payload.lstrip().startswith(b"{"):
            return json.loads(payload)
        return json.loads(crypto.aes_ecb_decrypt(UDP_KEY, payload))
    except (json.JSONDecodeError, ValueError):
        return {}


def _record(info: dict) -> dict:
    key = str(info.get("7") or info.get("uuid") or "")
    return {
        "id": str(info["gwId"]),
        "uuid": str(info.get("uuid") or ""),
        "ip": str(info.get("ip") or ""),
        "version": str(info.get("version") or ""),
        "key": key,
    }


def watch(timeout: float = 10.0) -> list[dict]:
    """Listen on the Tuya UDP broadcast ports and return every device seen.

    Devices push their info packet unsolicited, so this needs no probing: it
    collects `{id, uuid, ip, version, key}` per `gwId` until *timeout* seconds
    pass with no new datagram. Port 6666 is often silent while 6667 carries the
    broadcasts, so a silent first port gets a short second budget.
    """
    seen: dict[str, dict] = {}
    for port in UDP_PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(timeout)
        try:
            sock.bind(("0.0.0.0", port))  # nosec B104
        except OSError:
            sock.close()
            continue
        got = False
        try:
            while True:
                raw, _addr = sock.recvfrom(8192)
                info = _decode_broadcast(raw)
                if not isinstance(info, dict) or not info.get("gwId"):
                    continue
                seen[str(info["gwId"])] = _record(info)
            got = True
        except TimeoutError:
            got = False
        finally:
            sock.close()
        if got or seen or timeout <= 1:
            break
        timeout = 1.0
    return list(seen.values())


# --- cloud OpenAPI -------------------------------------------------------


def _cloud_get(url: str, headers: dict) -> dict:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=CLOUD_TIMEOUT) as resp:  # nosec B310
        body = json.loads(resp.read().decode("utf-8"))
    if not body.get("success", True):
        raise RuntimeError(f"tuya cloud: {body.get('msg') or body.get('code')}")
    return body.get("result", {})


def cloud_devices(
    token: str, endpoint: str = "https://openapi.tuyaus.com"
) -> list[dict]:
    """List every device on the account with its `local_key`, from the cloud.

    Needs the free `access_token` (from the IoT platform's API Explorer, or a
    QR login). Returns `{id, uuid, name, model, category, product_id, key, sub,
    node_id}` per device — the same fields `config.toml` consumes. Pick the
    endpoint for your region: `tuyaus.com`, `tuya.com`, or `tuya.cn`.
    """
    headers = {
        "a": "t",  # Tuya's compact header name for the access token
        "t": token,
        "accept": "application/json",
        "content-type": "application/json",
    }
    base = endpoint.rstrip("/")
    ids = _cloud_get(f"{base}/v1.0/devices", headers)
    result = []
    for item in ids.get("list", []):
        did = item.get("id") or item.get("dev_id")
        if not did:
            continue
        detail = _cloud_get(f"{base}/v1.0/devices/{did}", headers)
        result.append(
            {
                "id": did,
                "uuid": detail.get("uuid", ""),
                "name": detail.get("name", ""),
                "model": detail.get("model", ""),
                "category": detail.get("category", ""),
                "product_id": detail.get("product_id", ""),
                "key": detail.get("local_key", ""),
                "sub": bool(detail.get("sub", False)),
                "node_id": detail.get("node_id", "") or "",
            }
        )
    return result


def merge_devices(watched: list[dict], cloud: list[dict]) -> list[dict]:
    """Join LAN records and cloud records by device id.

    Cloud values win for `uuid` / `name` / `model` / `category` / `key`; the
    LAN supplies `ip` and `version`, which the cloud reports as a WAN address.
    Devices present in only one source are still returned.
    """
    merged: dict[str, dict] = {}
    for rec in watched:
        if rec.get("id"):
            merged[str(rec["id"])] = dict(rec)
    for rec in cloud:
        did = str(rec.get("id") or "")
        if not did:
            continue
        base = merged.get(did, {})
        joined = {
            "id": did,
            "uuid": rec.get("uuid") or base.get("uuid", ""),
            "name": rec.get("name", ""),
            "model": rec.get("model", ""),
            "category": rec.get("category", ""),
            "product_id": rec.get("product_id", ""),
            "ip": base.get("ip", ""),
            "version": base.get("version", ""),
            "key": rec.get("key") or base.get("key", ""),
            "sub": rec.get("sub", False),
            "node_id": rec.get("node_id", ""),
        }
        merged[did] = {k: v for k, v in joined.items() if v not in ("", None)}
    return list(merged.values())
