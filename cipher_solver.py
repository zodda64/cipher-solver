#!/usr/bin/env python3
"""
cipher_solver.py -- Try common CTF classical ciphers and encodings at once.

Usage:
    python3 cipher_solver.py "ciphertext"
    echo "ciphertext" | python3 cipher_solver.py

What it does:
    Decodes the input with every method that often appears in CTFs
    and prints all results. The method that yields readable English
    or a flag (a line containing "{...}") is likely the right one.
    Results containing both "{" and "}" are marked with "<<< FLAG?".
"""

import base64
import string
import sys

# Results with a lower ratio of printable characters are hidden as noise.
PRINTABLE_THRESHOLD = 0.85


def show(label, value):
    """Print one result on a single line, marking it if it looks like a flag."""
    if not value:
        return
    # Skip results that are mostly unprintable; they are almost always wrong.
    printable = sum(c in string.printable for c in value)
    if printable / len(value) < PRINTABLE_THRESHOLD:
        return
    mark = "   <<< FLAG?" if "{" in value and "}" in value else ""
    print(f"[{label:14}] {value}{mark}")


def shift_letter(c, shift):
    """Shift a single letter by `shift` positions, keeping its case."""
    if c.isupper():
        return chr((ord(c) - ord("A") + shift) % 26 + ord("A"))
    if c.islower():
        return chr((ord(c) - ord("a") + shift) % 26 + ord("a"))
    return c


def caesar_all(text):
    """Caesar cipher: try every shift from 1 to 25 (ROT13 is shift 13)."""
    for shift in range(1, 26):
        show(f"Caesar +{shift}", "".join(shift_letter(c, shift) for c in text))


def atbash(text):
    """Atbash cipher: replace each letter with its mirror (A<->Z, B<->Y, ...)."""
    out = []
    for c in text:
        if c.isupper():
            out.append(chr(ord("Z") - (ord(c) - ord("A"))))
        elif c.islower():
            out.append(chr(ord("z") - (ord(c) - ord("a"))))
        else:
            out.append(c)
    show("Atbash", "".join(out))


def try_base64(text):
    """Decode Base64. Extra padding is added so unpadded input also works."""
    try:
        return base64.b64decode(text + "===").decode("utf-8", "replace")
    except Exception:
        return None


def try_base32(text):
    """Decode Base32 (case-insensitive, padding added automatically)."""
    try:
        return base64.b32decode(text.upper() + "======").decode("utf-8", "replace")
    except Exception:
        return None


def try_hex(text):
    """Decode hex. Accepts spaces and '0x' / '\\x' prefixes, e.g. '70 69 63 6f'."""
    try:
        cleaned = text.replace(" ", "").replace("0x", "").replace("\\x", "")
        return bytes.fromhex(cleaned).decode("utf-8", "replace")
    except Exception:
        return None


def try_base85(text):
    """Decode Base85."""
    try:
        return base64.b85decode(text).decode("utf-8", "replace")
    except Exception:
        return None


def try_binary(text):
    """Decode 8-bit binary, e.g. '01100001 01100010 01100011' -> 'abc'."""
    bits = text.replace(" ", "")
    if bits and set(bits) <= {"0", "1"} and len(bits) % 8 == 0:
        return "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits), 8))
    return None


def try_decimal(text):
    """Decode space-separated ASCII codes, e.g. '112 105 99 111' -> 'pico'."""
    parts = text.split()
    if parts and all(p.isdigit() for p in parts):
        try:
            return "".join(chr(int(p)) for p in parts)
        except (ValueError, OverflowError):
            return None
    return None


def xor_single_byte(text):
    """
    Single-byte XOR: try every key from 0 to 255.
    The input is treated as a hex string (e.g. '1b37...'),
    and only results that look like flags are shown.
    """
    try:
        data = bytes.fromhex(text.replace(" ", ""))
    except ValueError:
        return
    for key in range(256):
        try:
            s = bytes(b ^ key for b in data).decode("utf-8")
        except UnicodeDecodeError:
            continue
        if "{" in s and "}" in s:
            show(f"XOR key={key}", s)


def main():
    text = sys.argv[1] if len(sys.argv) > 1 else sys.stdin.read().strip()

    if not text:
        print('Usage: python3 cipher_solver.py "ciphertext"')
        return

    print(f"\nInput: {text}\n" + "-" * 60)

    # Classical ciphers
    caesar_all(text)
    atbash(text)

    # Encodings
    show("Base64", try_base64(text))
    show("Base32", try_base32(text))
    show("Hex", try_hex(text))
    show("Base85", try_base85(text))
    show("Binary", try_binary(text))
    show("Decimal", try_decimal(text))

    # XOR (hex input only)
    xor_single_byte(text)

    print("-" * 60)
    print("Look for readable English or lines with { }. "
          "If nothing matches, try another method.")


if __name__ == "__main__":
    main()
