"""The cross-binding discovery check accepts codec bits in the capability
flags only (tests/cross_binding/capability_diff.py). Needs no binding."""
from __future__ import annotations

import pathlib
import sys
import unittest
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "cross_binding"))
import capability_diff as cd  # noqa: E402


def vector_frame() -> bytes:
    """First frame of the XB_TX discovery vector (a discovery address)."""
    text = (ROOT / "tests" / "fixtures" / "cross_binding_vectors.txt").read_text(encoding="utf-8")
    line = next(line for line in text.splitlines() if line.startswith("discovery XB_TX "))
    return bytes.fromhex(line.split()[2].split(",")[0])


def with_crc(body: bytes) -> bytes:
    return body + zlib.crc32(body).to_bytes(4, "little")


def flip(frame: bytes, offset: int, bits: int) -> bytes:
    body = bytearray(frame[:-4])
    body[offset] ^= bits
    return with_crc(bytes(body))


class CapabilityDiffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.want = vector_frame()
        self.flags = cd.capability_flags_offset(self.want)

    def test_the_offset_is_the_capability_flags(self) -> None:
        self.assertEqual(self.flags, 59)
        self.assertEqual(int.from_bytes(self.want[self.flags:self.flags + 4], "little"), 0x0158)

    def test_codec_bits_in_the_flags_are_accepted(self) -> None:
        # The release-check failure: batch delta, lz-lite and zstd bits added.
        got = flip(self.want, self.flags + 1, 0x0E)
        self.assertEqual(got[-4:].hex(), "9e60b686")
        self.assertTrue(cd.differs_only_in_codec_bits(got, self.want, True))
        self.assertTrue(cd.differs_only_in_codec_bits(self.want, self.want, False))

    def test_a_codec_bit_anywhere_else_is_rejected(self) -> None:
        body = len(self.want) - 4
        for offset in range(body):
            if self.flags <= offset < self.flags + 4:
                continue
            for bits in (0x04, 0x08, 0x40):
                got = flip(self.want, offset, bits)
                self.assertFalse(cd.differs_only_in_codec_bits(got, self.want, True),
                                 f"offset {offset} bits {bits:#x}")

    def test_the_hostname_must_match(self) -> None:
        at = self.want.index(b"XB_TX") + 3
        got = with_crc(self.want[:at] + b"\\" + self.want[at + 1:-4])
        self.assertFalse(cd.differs_only_in_codec_bits(got, self.want, True))

    def test_other_flag_bits_a_bad_crc_or_another_frame_type_are_rejected(self) -> None:
        self.assertFalse(cd.differs_only_in_codec_bits(flip(self.want, self.flags, 0x10), self.want, True))
        bad_crc = flip(self.want, self.flags + 1, 0x0E)[:-4] + self.want[-4:]
        self.assertFalse(cd.differs_only_in_codec_bits(bad_crc, self.want, True))
        self.assertFalse(cd.differs_only_in_codec_bits(flip(self.want, self.flags + 1, 0x0E), self.want, False))
        self.assertFalse(cd.differs_only_in_codec_bits(self.want[:-1], self.want, True))


if __name__ == "__main__":
    unittest.main()
