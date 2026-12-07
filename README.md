# dns-dkim-key-length-checker

Check DKIM public-key lengths from DNS TXT records in a text file: the RSA modulus is measured from the real DER key, so 512-bit keys are CRITICAL, 1024-bit WEAK, 2048-bit OK and 3072-bit or more STRONG; Ed25519 keys are OK at 256 bits.

Sample input is included (sample-dkim-records.txt).

## How to run

```sh
python3 main.py sample-dkim-records.txt
```

## Example output

```
DKIM key length check: 7 records
bad.example.com (x): INVALID - public key is not a valid RSA key
nop.example.com (n): INVALID - no public key (p=) in record
shop.example.com (s2): CRITICAL - RSA key is only 512 bits, below the 1024-bit minimum
mail.example.com (s1): WEAK - RSA key is 1024 bits, deprecated, rotate to 2048
api.example.com (ed): OK - Ed25519 key, 256 bits
example.com (default): OK - RSA key is 2048 bits
old.example.com (o): STRONG - RSA key is 4096 bits
2 invalid, 1 critical, 1 weak, 0 unknown, 2 OK, 1 strong.
```

Standard library only. Run the tests with `python3 -m unittest discover`.
