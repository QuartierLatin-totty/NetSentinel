"""responder との通信規約: 符号化・検証・不正な入力(ファジング)。"""

from __future__ import annotations

import json
import random

import pytest

from netsentinel.core.errors import IpcError
from netsentinel.response import protocol as p
from netsentinel.response.protocol import ErrorCode, RequestError


def test_request_roundtrip() -> None:
    req = p.decode_request(p.encode_request(7, "block", {"dir": "in", "addr": "1.2.3.4", "ttl_s": 60, "reason": "日本語"}))
    assert (req.id, req.cmd) == (7, "block")
    a = p.parse_block_args(req.args)
    assert (a.direction, a.addr, a.ttl_s, a.reason, a.action_id) == ("in", "1.2.3.4", 60, "日本語", 0)


def test_response_roundtrip_ok_and_error() -> None:
    ok = p.decode_response(p.encode_ok(3, {"removed": True}))
    assert ok.ok and ok.id == 3 and ok.result == {"removed": True}
    bad = p.decode_response(p.encode_error(4, ErrorCode.REFUSED, "だめ"))
    assert not bad.ok and bad.error_code == "refused" and bad.error_message == "だめ"


def raw(**kw) -> bytes:
    return json.dumps({"v": 1, "id": 1, "cmd": "ping", "args": {}, **kw}).encode()


@pytest.mark.parametrize("data", [b"", b"x", b"[]", b"null", b"1", b'{"v":2,"id":1,"cmd":"ping"}', b'{"id":1,"cmd":"ping"}', b"\xff\xfe",
                                  b'{"v":1,"id":-1,"cmd":"ping"}', b'{"v":1,"id":true,"cmd":"ping"}', b'{"v":1,"id":1.5,"cmd":"ping"}',
                                  b'{"v":1,"id":1,"cmd":5}', b'{"v":1,"id":1,"cmd":"ping","args":[]}', raw(extra=1), b"[" * 100000])
def test_malformed_requests_are_bad_request(data) -> None:
    with pytest.raises(RequestError) as e:
        p.decode_request(data)
    assert e.value.code == ErrorCode.BAD_REQUEST


def test_unknown_command_keeps_the_request_id() -> None:
    with pytest.raises(RequestError) as e:
        p.decode_request(json.dumps({"v": 1, "id": 9, "cmd": "rm -rf"}).encode())
    assert e.value.code == ErrorCode.UNKNOWN_COMMAND and e.value.request_id == 9


def test_oversized_messages_are_refused_both_ways() -> None:
    with pytest.raises(RequestError):
        p.decode_request(b" " * (p.MAX_MESSAGE_BYTES + 1))
    with pytest.raises(IpcError):
        p.encode_request(1, "block", {"reason": "x" * p.MAX_MESSAGE_BYTES})
    with pytest.raises(IpcError):
        p.decode_response(b" " * (p.MAX_MESSAGE_BYTES + 1))


@pytest.mark.parametrize("args", [
    {}, {"dir": "in"}, {"dir": "in", "addr": "1.2.3.4"}, {"dir": "up", "addr": "1.2.3.4", "ttl_s": 5}, {"dir": "in", "addr": "", "ttl_s": 5},
    {"dir": "in", "addr": 5, "ttl_s": 5}, {"dir": "in", "addr": "1.2.3.4", "ttl_s": 0}, {"dir": "in", "addr": "1.2.3.4", "ttl_s": True},
    {"dir": "in", "addr": "1.2.3.4", "ttl_s": 1.5}, {"dir": "in", "addr": "1.2.3.4", "ttl_s": "60"}, {"dir": "in", "addr": "1.2.3.4", "ttl_s": 8 * 86400},
    {"dir": "in", "addr": "1.2.3.4", "ttl_s": 5, "extra": 1}, {"dir": "in", "addr": "1.2.3.4", "ttl_s": 5, "reason": 5},
    {"dir": "in", "addr": "1.2.3.4", "ttl_s": 5, "reason": "x" * 201}, {"dir": "in", "addr": "1.2.3.4", "ttl_s": 5, "action_id": -1},
    {"dir": "in", "addr": "1.2.3.4", "ttl_s": 5, "action_id": True}, {"dir": "in", "addr": "a" * 65, "ttl_s": 5}, {"dir": ["in"], "addr": "1.2.3.4", "ttl_s": 5},
])
def test_invalid_block_args(args) -> None:
    with pytest.raises(RequestError) as e:
        p.parse_block_args(args)
    assert e.value.code == ErrorCode.BAD_REQUEST


def test_other_commands_reject_unknown_args() -> None:
    p.require_no_args({})
    for args in ({"x": 1}, {"dir": "in"}):
        with pytest.raises(RequestError):
            p.require_no_args(args)
    p.parse_unblock_args({"dir": "out", "addr": "1.2.3.4"})
    with pytest.raises(RequestError):
        p.parse_unblock_args({"dir": "out", "addr": "1.2.3.4", "ttl_s": 5})


@pytest.mark.parametrize("data", [b"{}", b'{"v":1,"id":"x","ok":true}', b'{"v":1,"id":1,"ok":1}', b'{"v":1,"id":1,"ok":true,"result":[]}',
                                  b'{"v":1,"id":1,"ok":false}', b'{"v":1,"id":1,"ok":false,"error":{"code":5}}', b"nope"])
def test_malformed_responses_are_protocol_errors(data) -> None:
    with pytest.raises(IpcError):
        p.decode_response(data)


def test_fuzz_decode_request_only_raises_request_error() -> None:
    rng = random.Random(1)
    seeds = [p.encode_request(1, "block", {"dir": "in", "addr": "1.2.3.4", "ttl_s": 60}), p.encode_request(2, "ping")]
    for _ in range(4000):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 6)):
            op = rng.random()
            if op < 0.4 and data:
                data[rng.randrange(len(data))] = rng.randrange(256)
            elif op < 0.7 and data:
                del data[rng.randrange(len(data))]
            else:
                data.insert(rng.randrange(len(data) + 1), rng.randrange(256))
        try:
            req = p.decode_request(bytes(data))
        except RequestError:
            continue
        for fn in (p.parse_block_args, p.parse_unblock_args, p.require_no_args):  # 通ったものを引数の検証にかけても、RequestError 以外は出ない
            try:
                fn(req.args)
            except RequestError:
                pass
