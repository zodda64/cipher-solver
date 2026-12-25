# cipher_solver

A small command-line tool that tries common CTF classical ciphers and encodings on a string all at once.

When I find a suspicious string in a CTF challenge, I run it through this tool first.
It prints the result of every method, so the right one is easy to spot.

## Features

| Type | Methods |
| --- | --- |
| Classical ciphers | Caesar (all 25 shifts, including ROT13), Atbash |
| Encodings | Base64, Base32, Hex, Base85, Binary, Decimal (ASCII codes) |
| XOR | Single-byte XOR with all 256 keys (hex input only) |

- Results that are mostly unprintable are hidden as noise.
- Lines containing `{` and `}` are marked with `<<< FLAG?`.

## Requirements

- Python 3.8 or later
- No external libraries (standard library only)

## Usage

```bash
python3 cipher_solver.py "ciphertext"
```

You can also pass the input through a pipe:

```bash
echo "ciphertext" | python3 cipher_solver.py
```

## Example

```text
$ python3 cipher_solver.py "cGljb0NURntoZWxsb30="

Input: cGljb0NURntoZWxsb30=
------------------------------------------------------------
...
[Atbash        ] xToqy0MFImglADchy30=
[Base64        ] picoCTF{hello}   <<< FLAG?
------------------------------------------------------------
Look for readable English or lines with { }. If nothing matches, try another method.
```

The Base64 line gives the flag `picoCTF{hello}`.

Since Caesar keeps `{` and `}` as they are, every Caesar line gets the `<<< FLAG?` mark.
Look for the one that reads as real English:

```text
$ python3 cipher_solver.py "cvpbPGS{uryyb}"
...
[Caesar +12    ] ohbnBSE{gdkkn}   <<< FLAG?
[Caesar +13    ] picoCTF{hello}   <<< FLAG?
[Caesar +14    ] qjdpDUG{ifmmp}   <<< FLAG?
...
```

## Limitations

- Only one method is applied at a time. Layered encodings (e.g. Base64 inside hex) need to be decoded step by step.
- Vigenère and other ciphers that need a key are not supported yet.

## License

MIT
