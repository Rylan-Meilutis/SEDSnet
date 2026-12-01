#!/usr/bin/env python3
"""Re-encode SEDSnet 7-9 canonical frames in the SEDSnet 10 wire format.

SEDSnet 10 gives every application frame (every type but the built-in
control types 1..=18) an origin field after the reliable header and before
the payload (see CHANGELOG, Unreleased, and docs/wiki/Technical-Wire-Format.md):

    [epoch: u16 LE] [seq: u16 LE, only when the epoch is nonzero]

and drops SEDSnet 9's reliable header origin (bit 0x10, 4 bytes), whose
value moves to the new field. ACK-only frames never carry the field. Every
other field is unchanged, so packet IDs are unchanged.

Library use:
    convert_canonical(old_frame: bytes) -> bytes

Command line:
    wire_v9_to_v10.py --hex HEX       one canonical frame, hex in/out

Side-transport template and compact streams depend on the sender's state:
capture them again.
"""

import struct
import sys
import zlib

LAST_CONTROL_TYPE = 18


def _uleb(buf, off):
    value = 0
    shift = 0
    while True:
        byte = buf[off]
        off += 1
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value, off
        shift += 7


def _crc(data):
    return struct.pack("<I", zlib.crc32(bytes(data)) & 0xFFFFFFFF)


def convert_canonical(frame):
    """A SEDSnet 7-9 canonical frame (CRC included) in the SEDSnet 10 layout."""
    frame = bytes(frame)
    data, crc = frame[:-4], frame[-4:]
    if _crc(data) != crc:
        raise ValueError("crc mismatch")
    flags = data[0]
    if flags & 0x60 == 0x60:
        raise ValueError("not a canonical frame")
    ty, off = _uleb(data, 1)
    _, off = _uleb(data, off)  # source
    if flags & 0x80:
        _, off = _uleb(data, off)  # time epoch
    if flags & 0x60 == 0x20:
        _, off = _uleb(data, off)
    elif flags & 0x60 == 0x40:
        count, off = _uleb(data, off)
        for _ in range(count):
            _, off = _uleb(data, off)
    contract_reliable = False
    if flags & 0x04:
        length, off = _uleb(data, off)
        contract_reliable = length > 0 and data[off] & 0x04 != 0
        off += length
    _, off = _uleb(data, off)  # timestamp
    if flags & 0x11:
        _, off = _uleb(data, off)  # logical size
    if flags & 0x08:
        _, off = _uleb(data, off)  # nonce
    head = bytearray(data[:off])
    origin = None
    ack_only = False
    if flags & 0x02 or contract_reliable:
        wire = data[off]
        ack_only = wire & 0x01 != 0
        rel = bytearray([wire & ~0x10 & 0xFF])
        off += 1
        start = off
        if wire & 0x04:
            _, off = _uleb(data, off)
        if wire & 0x08:
            _, off = _uleb(data, off)
        rel += data[start:off]
        if wire & 0x10:
            origin = data[off : off + 4]
            off += 4
        head += rel
    if (ty == 0 or ty > LAST_CONTROL_TYPE) and not ack_only:
        if origin is not None and origin[:2] != b"\0\0" and origin[2:] != b"\0\0":
            head += origin
        else:
            head += b"\0\0"
    out = bytes(head) + data[off:]
    return out + _crc(out)


def main(argv):
    if len(argv) == 3 and argv[1] == "--hex":
        print(convert_canonical(bytes.fromhex(argv[2])).hex())
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
