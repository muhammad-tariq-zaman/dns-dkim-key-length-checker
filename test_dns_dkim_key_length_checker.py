import base64
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unittest
from main import check, parse_record, rsa_modulus_bits


def der_len(n):
    if n < 128:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag, content):
    return bytes([tag]) + der_len(len(content)) + content


def rsa_b64(bits):
    nbytes = (bits + 7) // 8
    modulus = bytearray(nbytes)
    modulus[0] = 0x80
    pubkey = tlv(0x30, tlv(0x02, b"\x00" + bytes(modulus))
                 + tlv(0x02, b"\x01\x00\x01"))
    algid = tlv(0x30, tlv(0x06, bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
                                       0x01, 0x01, 0x01]))
                 + tlv(0x05, b""))
    spki = tlv(0x30, algid + tlv(0x03, b"\x00" + pubkey))
    return base64.b64encode(spki).decode()


def entry(key_type, public):
    if public is None:
        record = "v=DKIM1; k=rsa;"
    else:
        record = f"v=DKIM1; k={key_type}; p={public}"
    return parse_record(f"example.com default {record}")


class TestDnsDkimKeyLengthChecker(unittest.TestCase):
    def test_modulus_bits_measured_from_der(self):
        self.assertEqual(rsa_modulus_bits(base64.b64decode(rsa_b64(2048))),
                         2048)
        self.assertEqual(rsa_modulus_bits(base64.b64decode(rsa_b64(1024))),
                         1024)

    def test_2048_bit_key_is_ok(self):
        label, detail = check(entry("rsa", rsa_b64(2048)))
        self.assertEqual(label, "OK")
        self.assertIn("2048 bits", detail)

    def test_1024_bit_key_is_weak(self):
        label, detail = check(entry("rsa", rsa_b64(1024)))
        self.assertEqual(label, "WEAK")
        self.assertIn("deprecated", detail)

    def test_512_bit_key_is_critical(self):
        label, detail = check(entry("rsa", rsa_b64(512)))
        self.assertEqual(label, "CRITICAL")
        self.assertIn("below the 1024-bit minimum", detail)

    def test_4096_bit_key_is_strong(self):
        label, detail = check(entry("rsa", rsa_b64(4096)))
        self.assertEqual(label, "STRONG")
        self.assertIn("4096 bits", detail)

    def test_ed25519_key_is_ok(self):
        label, detail = check(entry("ed25519",
                                    base64.b64encode(bytes(range(32))).decode()))
        self.assertEqual(label, "OK")
        self.assertIn("256 bits", detail)

    def test_ed25519_wrong_length_is_invalid(self):
        label, _ = check(entry("ed25519",
                               base64.b64encode(b"short").decode()))
        self.assertEqual(label, "INVALID")

    def test_bad_base64_is_invalid(self):
        label, _ = check(entry("rsa", "not-valid-base64!!!"))
        self.assertEqual(label, "INVALID")

    def test_missing_public_key_is_invalid(self):
        label, detail = check(entry("rsa", None))
        self.assertEqual(label, "INVALID")
        self.assertIn("no public key", detail)

    def test_unknown_key_type(self):
        label, detail = check(entry("dsa", rsa_b64(2048)))
        self.assertEqual(label, "UNKNOWN")
        self.assertIn("k=dsa", detail)

    def test_parse_record_splits_domain_and_selector(self):
        parsed = parse_record("mail.example.com s1 v=DKIM1; k=rsa; p=abc")
        self.assertEqual(parsed["domain"], "mail.example.com")
        self.assertEqual(parsed["selector"], "s1")
        self.assertEqual(parsed["fields"]["k"], "rsa")

    def test_sample_file_has_all_verdicts(self):
        import io
        from contextlib import redirect_stdout
        from main import main
        sample = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "sample-dkim-records.txt")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([sample]), 0)
        text = out.getvalue()
        self.assertIn("DKIM key length check: 7 records", text)
        self.assertIn("CRITICAL - RSA key is only 512 bits", text)
        self.assertIn("WEAK - RSA key is 1024 bits", text)
        self.assertIn("STRONG - RSA key is 4096 bits", text)
        self.assertIn("2 invalid, 1 critical, 1 weak, 0 unknown, "
                      "2 OK, 1 strong.", text)


if __name__ == "__main__":
    unittest.main()
