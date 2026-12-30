"""Builds data/countries.bin from the server-country database.

    python tools/countries.py FOLDER

FOLDER holds server-country-ipv4.csv and server-country-ipv6.csv together with their
.sha256 files, all from https://github.com/sapics/ip-location-db (PDDL, public domain):
    .../releases/download/latest/server-country-ipv4.csv
    .../releases/download/checksum/server-country-ipv4.csv.sha256

The result, numbers little-endian: how many countries (u16), IPv4 ranges (u32) and IPv6
ranges (u32); two letters per country; the first address of every IPv4 range (u32), its
country (u8); the first /64 network of every IPv6 range (u64), its country (u8). A range
ends where the next one begins. Country 0 is "??": nobody knows.
"""
import csv
import hashlib
import ipaddress
import pathlib
import struct
import sys


def read(folder, version):
    file = folder / f"server-country-ipv{version}.csv"
    wanted = file.with_name(file.name + ".sha256").read_text().split()[0]
    if hashlib.sha256(file.read_bytes()).hexdigest() != wanted:
        sys.exit(f"{file.name} is damaged: its checksum is wrong")
    with file.open(newline="") as lines:
        for first, last, country in csv.reader(lines):
            yield int(ipaddress.ip_address(first)), int(ipaddress.ip_address(last)), country


def ranges(rows, bits):
    """Joins neighbours, fills gaps with "??" and drops the lowest `bits` of addresses."""
    result = [(0, "??")]
    end = 0

    def add(start, country):
        if result[-1][0] == start:
            result.pop()
        if not result or result[-1][1] != country:
            result.append((start, country))

    for first, last, country in rows:
        # A network split between countries goes to the first of them.
        first, after = max(first + (1 << bits) - 1 >> bits, end), (last >> bits) + 1
        if after <= first:
            continue
        if first > end:
            add(end, "??")
        add(first, country)
        end = after
    if end < 1 << (32 if bits == 0 else 64):
        add(end, "??")
    return result


folder = pathlib.Path(sys.argv[1])
data = pathlib.Path(__file__).parent.parent / "data"
v4, v6 = ranges(read(folder, 4), 0), ranges(read(folder, 6), 64)
countries = ["??"] + sorted({c for _, c in v4 + v6} - {"??"})
assert len(countries) < 256 and all(len(c) == 2 for c in countries)
number = {country: i for i, country in enumerate(countries)}
with (data / "countries.bin").open("wb") as out:
    out.write(struct.pack("<HII", len(countries), len(v4), len(v6)) + "".join(countries).encode())
    for table, form in (v4, "I"), (v6, "Q"):
        out.write(struct.pack(f"<{len(table)}{form}", *(start for start, _ in table)))
        out.write(bytes(number[country] for _, country in table))
print(f"{len(countries) - 1} countries, {len(v4)} IPv4 and {len(v6)} IPv6 ranges, {out.name}")
