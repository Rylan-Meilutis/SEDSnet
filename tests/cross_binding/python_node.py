"""Python side of the cross-binding wire test (see tests/fixtures/cross_binding_vectors.txt).

Run in a fresh interpreter: packet nonces and discovery stamps depend on what
the process sent before. Exits non-zero with a message on the first mismatch.
Never prints key material.
"""
from __future__ import annotations

import sys
import zlib
from pathlib import Path

import sedsnet as seds

CLOCK_MS = 1000
TX_HOSTNAME = "XB_TX"
RX_HOSTNAME = "XB_RX"
U8 = 2  # message data type code: UInt8
DATA = 0  # message class code: Data


def unhex(text: str) -> bytes:
    return b"" if text == "-" else bytes.fromhex(text)


def load(path: Path) -> list[list[str]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            rows.append(line.split())
    return rows


class Check:
    def __init__(self) -> None:
        self.failures: list[str] = []

    def eq(self, what: str, got, expected) -> None:
        if got != expected:
            self.failures.append(f"{what}: got {got!r}, expected {expected!r}")

    def true(self, what: str, value: bool) -> None:
        if not value:
            self.failures.append(what)


def register_schema(rows, check: Check) -> tuple[int, dict[str, int]]:
    sink = None
    types: dict[str, int] = {}
    for row in rows:
        if row[0] == "endpoint":
            sink = seds.register_endpoint(seds.endpoint_identity(row[1]), row[1])
    for row in rows:
        if row[0] == "type":
            name, count, policy = row[1], int(row[2]), int(row[3])
            types[name] = seds.register_data_type(
                seds.data_type_identity(name), name, True, count, U8, DATA, [sink],
                e2e_encryption=policy,
            )
    for row in rows:
        if row[0] == "identity":
            got = sink if row[1] == "endpoint" else types[row[2]]
            check.eq(f"identity {row[1]} {row[2]}", got, int(row[3]))
    return sink, types


def register_keys(rows) -> dict[int, bytes]:
    keys = {}
    for row in rows:
        if row[0] == "key":
            keys[int(row[1])] = unhex(row[2])
            seds.crypto_register_software_key(int(row[1]), keys[int(row[1])])
    return keys


def sender_router(key_id: int, frames: list[bytes]):
    router = seds.Router(now_ms=lambda: CLOCK_MS, e2e_mode=seds.ROUTER_E2E_REQUIRED_ONLY,
                         e2e_key_id=key_id)
    router.set_sender_id(TX_HOSTNAME)
    router.add_side_packed("wire", lambda frame: frames.append(bytes(frame)))
    return router


# Link capability bits a build advertises by its codec features (honest
# zstd decoding, delta batches with lz-lite and zstd), discovery.rs:
# PAYLOAD_COMPRESSION 0x40, BATCH_DELTA 0x200, BATCH_LZ 0x400, BATCH_ZSTD 0x800.
CODEC_CAPABILITY_BITS = 0x0000_0040 | 0x0000_0200 | 0x0000_0400 | 0x0000_0800


def differs_only_in_codec_bits(got: bytes, want: bytes) -> bool:
    """The vectors carry the default build's link capability flags; a build
    with other codec features (build.py test --all adds batching and zstd
    workspaces) advertises other codec bits, as the Rust leg allows. Accept
    a frame that differs from the vector only there: in one little-endian
    u32 by codec bits, with its own CRC32 valid."""
    if len(got) != len(want) or len(got) < 8:
        return False
    body = len(got) - 4
    if zlib.crc32(got[:body]) != int.from_bytes(got[body:], "little"):
        return False
    diffs = [i for i in range(body) if got[i] != want[i]]
    if not diffs:
        return True
    for start in range(max(0, diffs[-1] - 3), diffs[0] + 1):
        if start + 4 > body:
            continue
        mask = int.from_bytes(got[start:start + 4], "little") ^ int.from_bytes(
            want[start:start + 4], "little")
        if mask & ~CODEC_CAPABILITY_BITS == 0:
            return True
    return False


def first_of_type(frames: list[bytes], ty: int) -> bytes | None:
    for frame in frames:
        if seds.peek_header_py(frame)["ty"] == ty:
            return frame
    return None


def generate(rows, sink: int, types: dict[str, int], check: Check) -> None:
    # Discovery first: its stamps depend on what the process sent before.
    for row in rows:
        if row[0] == "discovery":
            frames: list[bytes] = []
            router = sender_router(0, frames)
            router.set_sender_id(row[1])
            frames.clear()
            router.announce_discovery()
            router.process_all_queues()
            # The schema advertisement lists the build's seed schema, which
            # differs between test environments; the other frames do not.
            schema_ty = seds.data_type_info_by_name("SEDSNET_DISCOVERY_SCHEMA")["id"]
            got = ",".join(f.hex() for f in frames if seds.peek_header_py(f)["ty"] != schema_ty)
            got_frames, want_frames = got.split(","), row[2].split(",")
            if len(got_frames) == len(want_frames) and all(
                    differs_only_in_codec_bits(unhex(g), unhex(w))
                    for g, w in zip(got_frames, want_frames)):
                got = row[2]
            check.eq(f"discovery {row[1]}", got, row[2])
    for row in rows:
        if row[0] == "crypto":
            key_id, nonce, aad, plain = int(row[1]), unhex(row[2]), unhex(row[3]), unhex(row[4])
            ciphertext, tag = seds.crypto_seal(key_id, nonce, aad, plain)
            check.eq(f"crypto {key_id} ciphertext", ciphertext.hex(), row[5])
            check.eq(f"crypto {key_id} tag", tag.hex(), row[6])
            check.eq(f"crypto {key_id} open", seds.crypto_open(key_id, nonce, aad, ciphertext, tag), plain)
        elif row[0] == "credential":
            root = unhex(row[1])
            fields = [int(v) for v in row[2:8]]
            cred = seds.crypto_issue_managed_credential(root, *fields)
            check.eq("credential", cred.hex(), row[9])
            info = seds.crypto_verify_managed_credential(root, cred, int(row[8]))
            check.eq("credential fields", [info[k] for k in (
                "subject_id", "key_id", "epoch", "not_before_ms", "not_after_ms", "permissions")], fields)
        elif row[0] == "frame":
            frames = []
            router = sender_router(int(row[2]), frames)
            ty = types[row[1]]
            router.transmit_message(seds.make_packet(ty, TX_HOSTNAME, [sink], int(row[3]), unhex(row[4])))
            router.process_all_queues()
            frame = first_of_type(frames, ty)
            check.eq(f"frame {row[1]} {row[3]}", frame.hex() if frame else None, row[5])


def receiver(sink: int, key_id: int):
    delivered: list[tuple[int, str, bytes]] = []

    def on_packet(pkt) -> None:
        delivered.append((pkt.ty, pkt.sender, bytes(pkt.payload)))

    router = seds.Router(now_ms=lambda: CLOCK_MS, handlers=[(sink, on_packet, None)],
                         e2e_mode=seds.ROUTER_E2E_REQUIRED_ONLY, e2e_key_id=key_id)
    router.set_sender_id(RX_HOSTNAME)
    side = router.add_side_packed("wire", lambda frame: None)
    return router, side, delivered


def try_receive(router, side: int, frame: bytes) -> bool:
    try:
        router.receive_packed_from_side(side, frame)
        router.process_all_queues()
        return True
    except RuntimeError:
        return False


def consume(rows, sink: int, types: dict[str, int], keys: dict[int, bytes], check: Check) -> None:
    frames = [row for row in rows if row[0] == "frame"]
    first_key = int(frames[0][2])
    router, side, delivered = receiver(sink, first_key)
    for row in rows:
        if row[0] == "discovery":
            for frame in row[2].split(","):
                check.true("discovery frame accepted", try_receive(router, side, unhex(frame)))
            check.true(f"discovery learned {row[1]}", router.resolve_hostname(row[1]) is not None)
    for row in frames:
        check.true(f"frame {row[1]} {row[3]} accepted", try_receive(router, side, unhex(row[5])))
    check.eq("decoded frames", delivered,
             [(types[r[1]], TX_HOSTNAME, unhex(r[4])) for r in frames])

    # A relay forwards sealed frames unchanged; it never needs the key.
    forwarded: list[bytes] = []
    relay = seds.Relay(now_ms=lambda: CLOCK_MS)
    ingress = relay.add_side_packed("in", lambda frame: None)
    relay.add_side_packed("out", lambda frame: forwarded.append(bytes(frame)))
    relay.rx_packed_from_side(ingress, unhex(frames[0][5]))
    relay.process_all_queues()
    check.eq("relay forwarded sealed frame", first_of_type(forwarded, types[frames[0][1]]),
             unhex(frames[0][5]))

    # Removing a key stops decryption; registering it again restores it.
    sealed = next(r for r in frames if types[r[1]] == types[frames[0][1]] and int(r[2]) != first_key)
    key_id = int(sealed[2])
    check.true("remove key", seds.crypto_remove_software_key(key_id))
    router, side, delivered = receiver(sink, first_key)
    check.true("frame rejected without its key", not try_receive(router, side, unhex(sealed[5])))
    check.eq("nothing delivered without key", delivered, [])
    seds.crypto_register_software_key(key_id, keys[key_id])
    router, side, delivered = receiver(sink, first_key)
    check.true("frame accepted after re-registering", try_receive(router, side, unhex(sealed[5])))
    check.eq("delivered after re-registering", len(delivered), 1)

    # A rotated (different) key under the same id fails authentication.
    seds.crypto_register_software_key(key_id, bytes(32))
    router, side, delivered = receiver(sink, first_key)
    check.true("frame rejected after rotation", not try_receive(router, side, unhex(sealed[5])))
    seds.crypto_register_software_key(key_id, keys[key_id])


def fec_vectors(rows, check: Check) -> None:
    """Regenerate each fec row's repairs with FecEncoder, then lose every source
    (and every pair when r >= 2) and rebuild it with FecDecoder."""
    from itertools import combinations
    for row in rows:
        if row[0] != "fec":
            continue
        k, r, mtu = int(row[1]), int(row[2]), int(row[3])
        sources = [unhex(f) for f in row[4].split(",")]
        enc = seds.FecEncoder(k, r)
        for frame in sources:
            enc.protect(frame)
        repairs = enc.emit_repairs(mtu)
        check.eq(f"fec {k} {r} {mtu}", ",".join(b.hex() for b in repairs), row[5])
        patterns = [(i,) for i in range(len(sources))]
        if r >= 2:
            patterns += list(combinations(range(len(sources)), 2))
        for lost in patterns:
            dec = seds.FecDecoder()
            for i, frame in enumerate(sources):
                if i not in lost:
                    dec.accept_source(frame)
            rebuilt = []
            for repair in repairs:
                rebuilt += dec.accept_repair(repair)
            check.eq(f"fec {k} {r} {mtu} lost {lost}", sorted(rebuilt),
                     sorted(sources[i] for i in lost))


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[1] / "fixtures" / "cross_binding_vectors.txt"
    rows = load(path)
    check = Check()
    seds.set_boot_epoch(0x5EED)  # frame origins are part of the vectors
    seds.crypto_clear_software_keys()
    seds.crypto_clear_provider()
    sink, types = register_schema(rows, check)
    keys = register_keys(rows)
    generate(rows, sink, types, check)
    consume(rows, sink, types, keys, check)
    fec_vectors(rows, check)
    seds.crypto_clear_software_keys()
    for failure in check.failures:
        print(f"python cross-binding: {failure}", file=sys.stderr)
    if not check.failures:
        print("python cross-binding: ok")
    return 1 if check.failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
