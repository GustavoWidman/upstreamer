#!/usr/bin/env python3
"""Writes examples.blood: the files of ../../examples as Blood string constants.

`embed.py --check` fails when examples.blood is not what the files give.
"""

import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = HERE / "examples.blood"


def listed():
    """Name and description of each example, in the order `example --list` prints them."""
    source = (ROOT / "src/main.rs").read_text()
    table = source.split("const EXAMPLES", 1)[1].split("\n];", 1)[0]
    return re.findall(r'\(\s*"([^"]+)",\s*"([^"]+)",\s*include_str!', table)


def literal(text):
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$")
    return f'"{escaped}"'


def render():
    out = [
        "namespace upstreamer.examples",
        "",
        "// Written by embed.py from the files in ../../examples. Do not edit.",
        "",
        "pub struct Example { name: str, about: str, text: str }",
        "",
        "/// The configs `upstreamer example` prints. The first is the default.",
        "pub fn all() -> Vec<Example> {",
        "    [",
    ]
    for name, about in listed():
        text = (ROOT / "examples" / f"{name}.toml").read_text()
        out.append(
            f"        Example {{ name: {literal(name)}, about: {literal(about)}, text: {literal(text)} }},"
        )
    out += ["    ]", "}", ""]
    return "\n".join(out)


def main():
    text = render()
    if sys.argv[1:] == ["--check"]:
        if OUT.read_text() != text:
            sys.exit("examples.blood is stale: run blood/upstreamer/embed.py")
        return
    OUT.write_text(text)


main()
