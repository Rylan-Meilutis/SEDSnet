"""The vendored post-quantum C libraries export only seds_-prefixed globals.

slhdsa-c has no namespace option; build.rs renames its globals from
vendor/pq/seds_slhdsa_symbols.txt. This test compiles the same files with the
same defines as build.rs and fails if any defined global symbol lacks the
prefix (a firmware function such as sha2_256 could otherwise replace the
verifier's hash at link time), or if the list names a symbol that no longer
exists.

Mach-O (macOS) gives every C symbol a leading underscore; names are compared
with exactly one leading underscore removed there.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PQ = ROOT / "vendor" / "pq"
SLH_FILES = ["slh_dsa.c", "slh_sha2.c", "slh_shake.c", "sha2_256.c", "sha2_512.c",
             "sha3_api.c", "sha3_f1600.c"]
ALLOWED_PREFIXES = ("seds_",)


def slh_symbols():
    lines = (PQ / "seds_slhdsa_symbols.txt").read_text().splitlines()
    return [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]


# 32/64-bit Mach-O object magic in either byte order, plus universal binaries.
MACH_O_MAGICS = {bytes.fromhex(m) for m in (
    "feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "bebafeca")}


def is_mach_o(obj):
    with open(obj, "rb") as f:
        return f.read(4) in MACH_O_MAGICS


def c_symbol_name(name, mach_o):
    """The C-level name of an nm symbol: Mach-O adds one leading "_"."""
    if mach_o:
        return name[1:] if name.startswith("_") else name
    return name.lstrip("_") if name.startswith("_seds") else name


def parse_nm_globals(nm_output, mach_o):
    names = set()
    for line in nm_output.splitlines():
        parts = line.split()
        if len(parts) == 3:
            names.add(c_symbol_name(parts[2], mach_o))
    return names


def build_rs_slh_files():
    text = (ROOT / "build.rs").read_text()
    return [f for f in SLH_FILES if f'"{f}"' in text]


@unittest.skipUnless(shutil.which("cc") and shutil.which("nm"), "cc and nm required")
class PqSymbolTests(unittest.TestCase):
    def compile(self, out_dir, source, defines):
        obj = Path(out_dir) / (Path(source).stem + ".o")
        args = ["cc", "-std=c99", "-O1", "-c", f"-I{PQ}", str(source), "-o", str(obj)]
        args += [f"-D{d}" for d in defines]
        result = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return obj

    def globals_of(self, objs):
        result = subprocess.run(["nm", "-g", "--defined-only", *map(str, objs)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        mach_o = sys.platform == "darwin" or any(is_mach_o(o) for o in objs)
        return parse_nm_globals(result.stdout, mach_o)

    def test_build_rs_compiles_the_files_this_test_checks(self):
        self.assertEqual(build_rs_slh_files(), SLH_FILES)
        self.assertIn("seds_slhdsa_symbols.txt", (ROOT / "build.rs").read_text())

    def test_every_vendored_global_is_prefixed(self):
        renames = [f"{n}=seds_slh_{n}" for n in slh_symbols()]
        with tempfile.TemporaryDirectory() as temp:
            objs = [self.compile(temp, PQ / "slhdsa-c" / f, renames) for f in SLH_FILES]
            objs.append(self.compile(temp, PQ / "mlkem-native" / "mlkem_native.c",
                                     ['MLK_CONFIG_FILE="seds_mlkem_config.h"']))
            objs.append(self.compile(temp, PQ / "mldsa-native" / "mldsa_native.c",
                                     ['MLD_CONFIG_FILE="seds_mldsa_config.h"']))
            names = self.globals_of(objs)
        stray = sorted(n for n in names if not n.startswith(ALLOWED_PREFIXES))
        self.assertEqual(stray, [], "unprefixed globals; add them to "
                         "vendor/pq/seds_slhdsa_symbols.txt")
        self.assertIn("seds_slh_slh_verify", names)
        self.assertIn("seds_slh_slh_dsa_sha2_128s", names)

    def test_the_rename_list_has_no_stale_names(self):
        with tempfile.TemporaryDirectory() as temp:
            objs = [self.compile(temp, PQ / "slhdsa-c" / f, []) for f in SLH_FILES]
            names = self.globals_of(objs)
        # hash_slh_* live in slh_prehash.c, which SEDSnet does not compile;
        # they stay listed so enabling pre-hash keeps them prefixed.
        stale = sorted(set(slh_symbols()) - names - {"hash_slh_sign", "hash_slh_verify"})
        self.assertEqual(stale, [])


class NmNameTests(unittest.TestCase):
    """Name normalisation, checked with sample nm output on every host."""
    ELF = ("\nslh_sha2.o:\n0000000000000000 T seds_slh_slh_verify\n"
           "0000000000000040 T keccak_f1600\n0000000000000080 T _seds_x\n"
           "                 U memcpy\n")
    MACH_O = ("\nslh_sha2.o:\n0000000000000000 T _seds_slh_slh_verify\n"
              "0000000000000040 T _keccak_f1600\n0000000000000080 T __private\n")

    def test_elf_names_are_kept(self):
        self.assertEqual(parse_nm_globals(self.ELF, False),
                         {"seds_slh_slh_verify", "keccak_f1600", "seds_x"})

    def test_mach_o_strips_exactly_one_underscore(self):
        self.assertEqual(parse_nm_globals(self.MACH_O, True),
                         {"seds_slh_slh_verify", "keccak_f1600", "_private"})

    def test_object_format_is_read_from_magic(self):
        with tempfile.TemporaryDirectory() as temp:
            macho, elf = Path(temp) / "a.o", Path(temp) / "b.o"
            macho.write_bytes(bytes.fromhex("cffaedfe") + bytes(12))
            elf.write_bytes(b"\x7fELF" + bytes(12))
            self.assertTrue(is_mach_o(macho))
            self.assertFalse(is_mach_o(elf))


if __name__ == "__main__":
    unittest.main()
