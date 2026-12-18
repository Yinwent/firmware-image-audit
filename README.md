# firmware-image-audit

`fw-audit` checks common firmware download formats before flashing or archiving them. It validates record checksums and structure, then reports data address ranges, byte counts, entry points, and overlapping records.

Supported formats:

- Intel HEX (`:` records), including extended segment and linear addresses.
- Motorola S-record (`S0` through `S9` record families).

The tool uses only the Python standard library and does not modify the input image.

## Install

Requires Python 3.10 or later.

```console
python -m pip install .
```

## Use

```console
fw-audit firmware.hex
fw-audit firmware.srec --json
```

The command exits with code `0` for a structurally valid image, `1` when it finds image errors, and `2` when it cannot read the input file or arguments are invalid.

Example summary:

```text
File: firmware.hex
Format: Intel HEX
Records: 127 (124 data)
Data bytes: 3968
Address ranges:
  0x8000000–0x8000F7F (3968 bytes)
Result: valid
```

## Scope

This is a format and structure checker, not a replacement for the MCU vendor's programming tools. It does not infer device memory maps or verify cryptographic signatures. Always use the target vendor's flashing and security checks before programming production hardware.

## License

MIT. See [LICENSE](LICENSE).

