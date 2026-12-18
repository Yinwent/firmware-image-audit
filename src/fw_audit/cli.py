"""Command-line interface for firmware-image-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .formats import AuditResult, audit_file


def _summary(result: AuditResult, source: Path) -> dict[str, object]:
    ranges = result.address_ranges()
    return {
        "file": str(source),
        "format": result.format,
        "records": result.records,
        "data_records": result.data_records,
        "data_bytes": result.data_bytes,
        "address_ranges": [
            {"start": f"0x{start:X}", "end": f"0x{end:X}", "size": end - start + 1}
            for start, end in ranges
        ],
        "start_address": None if result.start_address is None else f"0x{result.start_address:X}",
        "errors": result.errors,
        "valid": not result.errors,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fw-audit",
        description="Validate checksums and address structure in Intel HEX and Motorola S-record images.",
    )
    parser.add_argument("image", type=Path, help="firmware image to inspect")
    parser.add_argument("--json", action="store_true", help="print a machine-readable JSON summary")
    return parser


def main() -> int:
    args = _parser().parse_args()
    if not args.image.is_file():
        print(f"fw-audit: file not found: {args.image}", file=sys.stderr)
        return 2
    try:
        result = audit_file(args.image)
    except OSError as exc:
        print(f"fw-audit: cannot read {args.image}: {exc}", file=sys.stderr)
        return 2

    summary = _summary(result, args.image)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"File: {summary['file']}")
        print(f"Format: {summary['format']}")
        print(f"Records: {summary['records']} ({summary['data_records']} data)")
        print(f"Data bytes: {summary['data_bytes']}")
        if summary["address_ranges"]:
            print("Address ranges:")
            for item in summary["address_ranges"]:
                print(f"  {item['start']}–{item['end']} ({item['size']} bytes)")
        if summary["start_address"]:
            print(f"Start address: {summary['start_address']}")
        if result.errors:
            print("Findings:")
            for finding in result.errors:
                print(f"  ERROR: {finding}")
        else:
            print("Result: valid")
    return 0 if not result.errors else 1


if __name__ == "__main__":
    raise SystemExit(main())

