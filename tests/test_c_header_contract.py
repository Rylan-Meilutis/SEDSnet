"""The C header declares the types the Rust C ABI reads and returns."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def header_without_comments() -> str:
    text = (ROOT / "C-Headers" / "sedsnet.h").read_text(encoding="utf-8")
    return re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)


def exported_functions() -> dict[str, tuple[str, str]]:
    """name -> (parameter list, body) of every `extern "C"` function."""
    sources = [ROOT / "src" / "c_api.rs", *sorted((ROOT / "src" / "c_api").rglob("*.rs"))]
    found = {}
    for path in sources:
        if "tests" in path.relative_to(ROOT / "src").parts:
            continue
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r'pub (?:unsafe )?extern "C" fn (\w+)\s*\((.*?)\)', text, re.DOTALL):
            end = text.find("\n}\n", match.end())
            found[match.group(1)] = (match.group(2), text[match.end():end])
    return found


def declaration(header: str, name: str) -> re.Match | None:
    return re.search(r"([\w\s\*]+?)\b" + name + r"\s*\((.*?)\)\s*;", header, re.DOTALL)


class CHeaderContract(unittest.TestCase):
    def test_functions_that_return_sizes_are_not_declared_sedsresult(self) -> None:
        """A SedsResult return holds only status codes; sizes and counts need int32_t."""
        header = header_without_comments()
        functions = exported_functions()
        offenders = []
        for name in re.findall(r"\bSedsResult\s+(seds_\w+)\s*\(", header):
            body = functions.get(name, ("", ""))[1]
            if re.search(r"write_str_to_buf|\bneeded as i32|\bcount as i32|\blen\(\) as i32", body):
                offenders.append(name)
        self.assertEqual(offenders, [], "declare these int32_t: they also return sizes")

    def test_bool_parameters_are_bool_in_the_header(self) -> None:
        """A Rust `bool` parameter is UB for any value but 0/1: the header must say bool."""
        header = header_without_comments()
        offenders = []
        for name, (params, _) in exported_functions().items():
            decl = declaration(header, name)
            if decl is None:
                continue
            for param in params.split(","):
                if not re.search(r":\s*bool\s*$", param.strip()):
                    continue
                arg = param.split(":")[0].strip()
                typed = re.search(r"([\w\s\*]+?)\b" + arg + r"\b", decl.group(2))
                if typed is None or typed.group(1).split()[-1] != "bool":
                    offenders.append(f"{name}({arg})")
        self.assertEqual(offenders, [])

    def test_integer_enum_parameters_use_their_integer_type(self) -> None:
        header = header_without_comments()
        for name, param, c_type in [
            ("seds_router_add_side_packed_profile", "profile", "uint32_t"),
            ("seds_router_add_side_packed_profile_with_priority", "profile", "uint32_t"),
            ("seds_relay_add_side_packed_profile", "profile", "uint32_t"),
            ("seds_router_set_source_route_mode", "mode", "int32_t"),
            ("seds_relay_set_source_route_mode", "mode", "int32_t"),
        ]:
            decl = declaration(header, name)
            self.assertIsNotNone(decl, name)
            self.assertRegex(decl.group(2), r"\b" + c_type + r"\s+" + param + r"\b", name)


if __name__ == "__main__":
    unittest.main()
