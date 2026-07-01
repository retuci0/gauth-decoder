#!/usr/bin/env python3

import sys, base64, urllib.parse

def read_varint(data, pos):
    result = shift = 0
    while True:
        b = data[pos]; pos += 1
        result |= (b & 0x7f) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7

def parse_fields(data):
    fields, pos = {}, 0
    while pos < len(data):
        tag, pos = read_varint(data, pos)
        fnum, wtype = tag >> 3, tag & 0x7
        if wtype == 0:
            val, pos = read_varint(data, pos)
        elif wtype == 2:
            length, pos = read_varint(data, pos)
            val = data[pos:pos+length]; pos += length
        else:
            raise ValueError(f"unsupported wire type {wtype} (field {fnum})")
        fields.setdefault(fnum, []).append(val)
    return fields

ALGOS = {0:"SHA1",1:"SHA1",2:"SHA256",3:"SHA512",4:"MD5"}
DIGITS = {0:6,1:6,2:8}
TYPES = {1:"hotp",2:"totp"}

def b32(b):
    return base64.b32encode(b).decode().rstrip("=")

def main():
    uri = sys.argv[1] if len(sys.argv) > 1 else input("paste otpauth-migration:// URI: ").strip()
    data_param = urllib.parse.unquote(uri.split("data=", 1)[1])
    data_param += "=" * (-len(data_param) % 4)
    raw = base64.b64decode(data_param)

    top = parse_fields(raw)
    for entry in top.get(1, []):
        f = parse_fields(entry)
        secret = f.get(1, [b""])[0]
        name   = f.get(2, [b""])[0].decode(errors="replace")
        issuer = f.get(3, [b""])[0].decode(errors="replace")
        algo   = f.get(4, [1])[0]
        digits = f.get(5, [1])[0]
        otype  = f.get(6, [2])[0]

        secret_b32 = b32(secret)
        label = f"{issuer}:{name}" if issuer else name

        print(f"--- {label} ---")
        print(f"setup key : {secret_b32}")
        print(f"algorithm : {ALGOS.get(algo,'SHA1')}  digits: {DIGITS.get(digits,6)}  type: {TYPES.get(otype,'totp')}")
        print(f"otpauth://{TYPES.get(otype,'totp')}/{urllib.parse.quote(label)}?secret={secret_b32}&issuer={urllib.parse.quote(issuer)}&algorithm={ALGOS.get(algo,'SHA1')}&digits={DIGITS.get(digits,6)}")
        print()

if __name__ == "__main__":
    main()