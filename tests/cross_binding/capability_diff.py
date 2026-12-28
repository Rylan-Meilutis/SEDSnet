"""Codec capability bits in the cross-binding discovery vectors.

The vectors carry the default build's link capability flags. A build with
other codec features (build.py test --all adds batching and zstd
workspaces) advertises other codec bits, as the Rust leg allows. Only that
difference is accepted, and only in the capability field.

Layout (src/discovery/messages.rs): the payload of a discovery address and
of a link capabilities frame ends with the fixed 18-byte capability record
(version u8, flags u32 LE, profile u8, three u32 LE), and the frame ends
with its CRC32. The flags therefore start 4 + 17 bytes before the end.
No SEDSnet import, so the check itself is tested without a binding.
"""
from __future__ import annotations

import zlib

# discovery.rs: PAYLOAD_COMPRESSION 0x40, BATCH_DELTA 0x200, BATCH_LZ 0x400,
# BATCH_ZSTD 0x800.
CODEC_CAPABILITY_BITS = 0x0000_0040 | 0x0000_0200 | 0x0000_0400 | 0x0000_0800
CRC_BYTES = 4
CAPABILITY_RECORD_BYTES = 18


def capability_flags_offset(frame: bytes) -> int:
    """Offset of the capability flags in a discovery address or link
    capabilities frame."""
    return len(frame) - CRC_BYTES - CAPABILITY_RECORD_BYTES + 1


def differs_only_in_codec_bits(got: bytes, want: bytes, carries_capabilities: bool) -> bool:
    """`got` equals `want` except for codec bits in the capability flags of a
    frame that carries them, and its own CRC32 is valid."""
    if got == want:
        return True
    if not carries_capabilities or len(got) != len(want):
        return False
    if len(got) < CRC_BYTES + CAPABILITY_RECORD_BYTES:
        return False
    body = len(got) - CRC_BYTES
    if zlib.crc32(got[:body]) != int.from_bytes(got[body:], "little"):
        return False
    start = capability_flags_offset(got)
    end = start + 4
    if got[:start] != want[:start] or got[end:body] != want[end:body]:
        return False
    mask = int.from_bytes(got[start:end], "little") ^ int.from_bytes(want[start:end], "little")
    return mask & ~CODEC_CAPABILITY_BITS == 0
