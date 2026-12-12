#!/usr/bin/env python3
"""Scrub identifying values from a file using a private map.

usage: scrub.py MAP.json IN OUT
IPv4 addresses are mapped consistently: private ranges -> 192.0.2.x, public -> 198.51.100.x / 203.0.113.x.
Version strings inside paths (e.g. ...\\150.0.7863.0\\...) are left alone by the look-behind.
"""
import ipaddress, json, re, sys

IP = re.compile(r"(?<![\w.\\])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
KEEP = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}


def main(map_path, src, dst):
    cfg = json.load(open(map_path))
    text = open(src, encoding="utf-8", errors="replace").read()
    for old in sorted(cfg["replace"], key=len, reverse=True):
        text = re.sub(re.escape(old), cfg["replace"][old], text, flags=re.I)
    seen, pools = {}, {"priv": ("192.0.2.", 10), "pub": ("198.51.100.", 10)}

    def sub(m):
        ip = m.group(1)
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return ip
        if ip in KEEP:
            return ip
        if ip not in seen:
            kind = "priv" if (a.is_private or ip.startswith("100.")) else "pub"
            prefix, n = pools[kind]
            if n > 254:  # spill public addresses into the third RFC 5737 block
                prefix, n = "203.0.113.", n - 245
            seen[ip] = f"{prefix}{n}"
            pools[kind] = (pools[kind][0], pools[kind][1] + 1)
        return seen[ip]

    open(dst, "w", encoding="utf-8").write(IP.sub(sub, text))
    print(f"{dst}: {len(seen)} IPs mapped")


if __name__ == "__main__":
    main(*sys.argv[1:4])
