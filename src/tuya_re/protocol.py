"""Transport-agnostic Tuya BLE session: handshake and datapoint exchange."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from struct import pack

from . import crypto, packet
from .config import Credentials
from .const import (
    Code,
    DPType,
    RESPONSE_TIMEOUT,
    SECURITY_FLAG_LOGIN,
    SECURITY_FLAG_SESSION,
)

_LOGGER = logging.getLogger(__name__)


def encode_dp_value(dp_type: DPType, value) -> bytes:
    match dp_type:
        case DPType.RAW | DPType.BITMAP:
            return bytes(value)
        case DPType.BOOL:
            return b"\x01" if value else b"\x00"
        case DPType.VALUE:
            return pack(">i", int(value))
        case DPType.ENUM:
            value = int(value)
            if value > 0xFFFF:
                return pack(">I", value)
            if value > 0xFF:
                return pack(">H", value)
            return pack(">B", value)
        case DPType.STRING:
            return str(value).encode()
    raise ValueError(f"unsupported dp type {dp_type}")


def decode_dp_value(dp_type: DPType, raw: bytes):
    match dp_type:
        case DPType.RAW | DPType.BITMAP:
            return raw
        case DPType.BOOL:
            return int.from_bytes(raw, "big") != 0
        case DPType.VALUE | DPType.ENUM:
            return int.from_bytes(raw, "big", signed=True)
        case DPType.STRING:
            return raw.decode()


class Session:
    def __init__(
        self,
        creds: Credentials,
        send: Callable[[bytes], Awaitable[None]],
        response_timeout: float = RESPONSE_TIMEOUT,
    ) -> None:
        self._creds = creds
        self._send = send
        self._timeout = response_timeout
        self._login_key = crypto.login_key(creds.local_key)
        self._session_key: bytes | None = None
        self._protocol_version = 3
        self._seq = 0
        self._pending: dict[int, asyncio.Future[bytes]] = {}
        self._reassembler = packet.Reassembler()
        self._write_lock = asyncio.Lock()
        self._ack_tasks: set[asyncio.Task] = set()
        self.paired = False
        self.dps: dict[int, object] = {}

    # ---- outgoing ----

    def _key_for_send(self, code: Code) -> tuple[bytes, int]:
        if code == Code.SENDER_DEVICE_INFO:
            return self._login_key, SECURITY_FLAG_LOGIN
        if not self._session_key:
            raise RuntimeError("handshake not completed")
        return self._session_key, SECURITY_FLAG_SESSION

    async def _request(self, code: Code, payload: bytes) -> bytes:
        self._seq += 1
        seq = self._seq
        future: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        self._pending[seq] = future
        await self._write(seq, 0, code, payload)
        try:
            return await asyncio.wait_for(future, self._timeout)
        except asyncio.TimeoutError:
            raise TimeoutError(
                f"no response to {code.name} within {self._timeout}s"
            ) from None
        finally:
            self._pending.pop(seq, None)

    async def _respond(self, response_to: int, code: Code, payload: bytes) -> None:
        self._seq += 1
        await self._write(self._seq, response_to, code, payload)

    async def _write(
        self, seq: int, response_to: int, code: Code, payload: bytes
    ) -> None:
        key, flag = self._key_for_send(code)
        frame = packet.build_frame(seq, response_to, code, payload)
        blob = packet.encrypt_frame(frame, key, flag)
        _LOGGER.debug("-> #%d %s payload=%s", seq, code.name, payload.hex())
        async with self._write_lock:
            for chunk in packet.split_packets(blob, self._protocol_version):
                await self._send(chunk)

    # ---- public API ----

    async def handshake(self) -> None:
        info = await self._request(Code.SENDER_DEVICE_INFO, b"")
        if len(info) < 46:
            raise packet.FrameError("device info response too short")
        self._protocol_version = info[2]
        srand = info[6:12]
        self._session_key = crypto.session_key(self._creds.local_key, srand)
        _LOGGER.debug(
            "device ver %d.%d, protocol %d, bound=%d",
            info[0],
            info[1],
            info[2],
            info[5],
        )

        pair = bytearray()
        pair += self._creds.uuid.encode()
        pair += self._creds.local_key[:6].encode()
        pair += self._creds.device_id.encode()
        pair += bytes(44 - len(pair))
        result = await self._request(Code.SENDER_PAIR, bytes(pair))
        # 0 = newly paired, 2 = already paired; anything else is an error
        if result and result[0] not in (0, 2):
            raise packet.FrameError(f"pairing failed, code {result[0]}")
        self.paired = True

    async def set_dp(self, dp_id: int, dp_type: DPType, value) -> None:
        encoded = encode_dp_value(dp_type, value)
        payload = bytes([dp_id, dp_type, len(encoded)]) + encoded
        result = await self._request(Code.SENDER_DPS, payload)
        if result and result[0] != 0:
            raise packet.FrameError(
                f"device rejected dp {dp_id} write, code {result[0]}"
            )

    async def request_status(self) -> None:
        result = await self._request(Code.SENDER_DEVICE_STATUS, b"")
        if result and result[0] != 0:
            raise packet.FrameError(f"device rejected status request, code {result[0]}")

    # ---- incoming ----

    def handle_notification(self, data: bytes) -> None:
        blob = self._reassembler.feed(data)
        if blob is None:
            return
        frame = packet.decrypt_frame(blob, self._key_for_flag)
        seq, response_to, code_value, payload = packet.parse_frame(frame)
        try:
            code = Code(code_value)
        except ValueError:
            _LOGGER.debug(
                "<- #%d unknown code %#06x %s", seq, code_value, payload.hex()
            )
            return
        _LOGGER.debug(
            "<- #%d %s resp_to=%d payload=%s",
            seq,
            code.name,
            response_to,
            payload.hex(),
        )
        self._dispatch(seq, response_to, code, payload)

    def _key_for_flag(self, flag: int) -> bytes | None:
        if flag == SECURITY_FLAG_LOGIN:
            return self._login_key
        if flag == SECURITY_FLAG_SESSION:
            return self._session_key
        return None

    def _dispatch(self, seq: int, response_to: int, code: Code, payload: bytes) -> None:
        match code:
            case Code.RECEIVE_DP:
                self._parse_dps(payload, 0)
                self._ack(seq, code, b"")
            case Code.RECEIVE_SIGN_DP:
                dp_seq = int.from_bytes(payload[:2], "big")
                flags = payload[2]
                self._parse_dps(payload, 3)
                self._ack(seq, code, pack(">HBB", dp_seq, flags, 0))
            case Code.RECEIVE_TIME1_REQ:
                tz = -int(time.timezone / 36)
                data = str(int(time.time() * 1000)).encode() + pack(">h", tz)
                self._ack(seq, code, data)
            case Code.RECEIVE_TIME2_REQ:
                t = time.localtime()
                tz = -int(time.timezone / 36)
                data = pack(
                    ">BBBBBBBh",
                    t.tm_year % 100,
                    t.tm_mon,
                    t.tm_mday,
                    t.tm_hour,
                    t.tm_min,
                    t.tm_sec,
                    t.tm_wday,
                    tz,
                )
                self._ack(seq, code, data)

        if response_to:
            future = self._pending.get(response_to)
            if future and not future.done():
                future.set_result(payload)

    def _ack(self, response_to: int, code: Code, payload: bytes) -> None:
        task = asyncio.ensure_future(self._respond(response_to, code, payload))
        self._ack_tasks.add(task)
        task.add_done_callback(self._ack_tasks.discard)

    def _parse_dps(self, data: bytes, pos: int) -> None:
        while len(data) - pos >= 4:
            dp_id = data[pos]
            dp_type = DPType(data[pos + 1])
            length = data[pos + 2]
            pos += 3
            raw = data[pos : pos + length]
            pos += length
            value = decode_dp_value(dp_type, raw)
            self.dps[dp_id] = value
            _LOGGER.debug("dp %d (%s) = %r", dp_id, dp_type.name, value)
