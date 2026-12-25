#!/usr/bin/env python3
"""Retarget a built module's vermagic at a kernel release that differs from
the tree it was compiled against.

The mapper never checks vermagic: it reads the object directly and resolves
symbols against the running kernel. The kernel's own loader does check it, so
a module built against a nearby release cannot be offered to the loader as a
control case for anything else. Rewriting the release string lets the same
object be used both ways.

The release string lives in the .modinfo section as a key=value pair, and its
length changes with the release, so the section is rewritten and everything
placed after it moves to keep the file consistent."""

import argparse
import struct
import sys

SHT_NOBITS = 8
ELF_SHOFF = 0x28
SHDR_OFFSET_FIELD = 0x18
SHDR_SIZE_FIELD = 0x20


def read_sections(blob):
    """Parse the section headers into a list of mutable dictionaries."""
    shoff, = struct.unpack_from("<Q", blob, ELF_SHOFF)
    entry_size, entry_count, string_index = struct.unpack_from("<HHH", blob, 0x3A)
    sections = []
    for index in range(entry_count):
        base = shoff + index * entry_size
        (name, section_type, flags, address, offset, size,
         link, info, alignment, entry_size_) = struct.unpack_from("<IIQQQQIIQQ", blob, base)
        sections.append({
            "index": index,
            "header": base,
            "name": name,
            "type": section_type,
            "offset": offset,
            "size": size,
        })
    return sections, shoff, entry_size, string_index


def section_name(blob, sections, string_index, section):
    """Read a section's name out of the string table it points at."""
    table = sections[string_index]
    start = table["offset"] + section["name"]
    return blob[start:blob.index(b"\0", start)].decode("utf-8", "replace")


def retarget(path, release):
    with open(path, "rb") as handle:
        blob = bytearray(handle.read())

    sections, shoff, entry_size, string_index = read_sections(blob)
    modinfo = next((entry for entry in sections
                    if section_name(blob, sections, string_index, entry) == ".modinfo"),
                   None)
    if modinfo is None:
        raise SystemExit("%s: no .modinfo section" % path)

    body = bytearray(blob[modinfo["offset"]:modinfo["offset"] + modinfo["size"]])
    marker = b"vermagic="
    start = body.find(marker)
    if start < 0:
        raise SystemExit("%s: no vermagic entry" % path)
    end = body.index(b"\0", start)
    previous = body[start + len(marker):end].decode()

    body = body[:start] + ("vermagic=" + release).encode() + body[end:]
    delta = len(body) - modinfo["size"]
    boundary = modinfo["offset"] + modinfo["size"]

    if delta:
        # Everything placed after the rewritten section moves with it, the
        # section header table included.
        moved = [entry for entry in sections
                 if entry["index"] != modinfo["index"]
                 and entry["type"] != SHT_NOBITS
                 and entry["offset"] >= boundary]
        for entry in moved:
            entry["offset"] += delta
        if shoff >= boundary:
            shoff += delta
            # The section header table moves with everything else, so the
            # address of each header moves too.
            for position, entry in enumerate(sections):
                entry["header"] = shoff + position * entry_size

        blob = blob[:modinfo["offset"]] + body + blob[boundary:]
        for entry in moved:
            struct.pack_into("<Q", blob, entry["header"] + SHDR_OFFSET_FIELD, entry["offset"])
        struct.pack_into("<Q", blob, ELF_SHOFF, shoff)

    struct.pack_into("<Q", blob, modinfo["header"] + SHDR_SIZE_FIELD, len(body))

    with open(path, "wb") as handle:
        handle.write(blob)

    print("%s: vermagic %s -> %s" % (path, previous, release))
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("module", help="the module to rewrite")
    parser.add_argument("release", help="the kernel release to claim")
    options = parser.parse_args()
    return retarget(options.module, options.release)


if __name__ == "__main__":
    sys.exit(main())