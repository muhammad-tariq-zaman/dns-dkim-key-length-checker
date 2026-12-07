"""Check DKIM public-key lengths from DNS TXT records in a text file.

Usage: python3 main.py sample-dkim-records.txt
Each line holds: domain selector record - the DKIM TXT record as it
appears in DNS, e.g. "v=DKIM1; k=rsa; p=MIGfMA0...". The public key
(p=) is base64-decoded and, for RSA keys, the DER
SubjectPublicKeyInfo is parsed to measure the real modulus length in
bits:
- under 1024 bits is CRITICAL (below the minimum);
- 1024 bits is WEAK (deprecated, rotate to 2048);
- 2048 bits is OK;
- 3072 bits or more is STRONG.
Ed25519 keys are fixed at 256 bits and are OK. Records with a missing
or unreadable key are INVALID, and unknown key types are UNKNOWN.
Problems come first, then OK and STRONG records.
"""
import argparse
import base64
import binascii
import sys


def read_tlv(data, offset):
    tag = data[offset]
    offset += 1
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("DER value runs past the end of the key")
    return tag, data[offset:end], end


def rsa_modulus_bits(spki):
    tag, outer, _ = read_tlv(spki, 0)
    if tag != 0x30:
        raise ValueError("key is not a DER SEQUENCE")
    _tag, _alg, pos = read_tlv(outer, 0)
    tag, bitstring, _ = read_tlv(outer, pos)
    if tag != 0x03 or not bitstring or bitstring[0] != 0:
        raise ValueError("key has no BIT STRING public key")
    tag, rsapub, _ = read_tlv(bitstring, 1)
    if tag != 0x30:
        raise ValueError("RSA public key is not a DER SEQUENCE")
    tag, modulus, _ = read_tlv(rsapub, 0)
    if tag != 0x02:
        raise ValueError("RSA public key has no INTEGER modulus")
    body = modulus.lstrip(b"\x00")
    if not body:
        raise ValueError("RSA modulus is zero")
    return (len(body) - 1) * 8 + body[0].bit_length()


def parse_record(line):
    parts = line.strip().split(None, 2)
    if len(parts) < 3:
        return None
    domain, selector, record = parts
    fields = {}
    for chunk in record.split(";"):
        chunk = chunk.strip()
        if "=" in chunk:
            key, value = chunk.split("=", 1)
            fields[key.strip().lower()] = value.strip()
    return {"domain": domain, "selector": selector, "fields": fields}


def check(entry):
    fields = entry["fields"]
    key_type = fields.get("k", "rsa").lower()
    public = fields.get("p")
    if not public:
        return ("INVALID", "no public key (p=) in record")
    if key_type == "ed25519":
        try:
            raw = base64.b64decode(public, validate=True)
        except (binascii.Error, ValueError):
            return ("INVALID", "public key is not valid base64")
        if len(raw) != 32:
            return ("INVALID",
                    f"Ed25519 key is {len(raw)} bytes, expected 32")
        return ("OK", "Ed25519 key, 256 bits")
    if key_type != "rsa":
        return ("UNKNOWN", f"unsupported key type k={key_type}")
    try:
        raw = base64.b64decode(public, validate=True)
        bits = rsa_modulus_bits(raw)
    except (binascii.Error, ValueError, IndexError):
        return ("INVALID", "public key is not a valid RSA key")
    if bits < 1024:
        return ("CRITICAL",
                f"RSA key is only {bits} bits, below the 1024-bit minimum")
    if bits == 1024:
        return ("WEAK", "RSA key is 1024 bits, deprecated, rotate to 2048")
    if bits >= 3072:
        return ("STRONG", f"RSA key is {bits} bits")
    return ("OK", f"RSA key is {bits} bits")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="DKIM records text file")
    args = parser.parse_args(argv)
    entries = []
    skipped = 0
    with open(args.path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            entry = parse_record(line)
            if entry is None:
                skipped += 1
                continue
            entries.append(entry)
    results = [(e, *check(e)) for e in entries]
    order = {"INVALID": 0, "CRITICAL": 1, "WEAK": 2, "UNKNOWN": 3,
             "OK": 4, "STRONG": 5}
    results.sort(key=lambda r: (order[r[1]], r[0]["domain"],
                                r[0]["selector"]))
    print(f"DKIM key length check: {len(results)} records")
    for entry, label, detail in results:
        print(f"{entry['domain']} ({entry['selector']}): {label} - {detail}")
    counts = {v: sum(1 for _, label, _ in results if label == v)
              for v in order}
    print(f"{counts['INVALID']} invalid, {counts['CRITICAL']} critical, "
          f"{counts['WEAK']} weak, {counts['UNKNOWN']} unknown, "
          f"{counts['OK']} OK, {counts['STRONG']} strong.")
    if skipped:
        print(f"Skipped {skipped} line(s) that are not DKIM records.",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
