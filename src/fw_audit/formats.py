"""Parsers and structural checks for Intel HEX and Motorola S-record files."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class DataSpan:
    start: int
    end: int
    line: int


@dataclass
class AuditResult:
    format: str
    records: int = 0
    data_records: int = 0
    data_bytes: int = 0
    spans: list[DataSpan] = field(default_factory=list)
    start_address: int | None = None
    errors: list[str] = field(default_factory=list)

    def address_ranges(self) -> list[tuple[int, int]]:
        merged: list[list[int]] = []
        for span in sorted(self.spans, key=lambda item: (item.start, item.end)):
            if not merged or span.start > merged[-1][1] + 1:
                merged.append([span.start, span.end])
            else:
                merged[-1][1] = max(merged[-1][1], span.end)
        return [(start, end) for start, end in merged]

    def check_overlaps(self) -> list[str]:
        findings: list[str] = []
        ordered = sorted(self.spans, key=lambda item: (item.start, item.end))
        furthest: DataSpan | None = None
        for span in ordered:
            if furthest is not None and span.start <= furthest.end:
                findings.append(
                    f"data at 0x{span.start:X} overlaps a record on line {furthest.line} "
                    f"(current line {span.line})"
                )
            if furthest is None or span.end > furthest.end:
                furthest = span
        return findings


def _record_bytes(text: str, line_no: int, result: AuditResult) -> bytes | None:
    try:
        return bytes.fromhex(text)
    except ValueError:
        result.errors.append(f"line {line_no}: record contains non-hexadecimal characters")
        return None


def parse_ihex(lines: Iterable[str]) -> AuditResult:
    result = AuditResult(format="Intel HEX")
    base = 0
    eof_seen = False

    for line_no, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line:
            continue
        if eof_seen:
            result.errors.append(f"line {line_no}: record appears after end-of-file record")
            continue
        if not line.startswith(":"):
            result.errors.append(f"line {line_no}: Intel HEX record must begin with ':'")
            continue
        record = _record_bytes(line[1:], line_no, result)
        if record is None:
            continue
        result.records += 1
        if len(record) < 5:
            result.errors.append(f"line {line_no}: record is shorter than the minimum header")
            continue
        byte_count, address_hi, address_lo, record_type = record[:4]
        address = (address_hi << 8) | address_lo
        if len(record) != byte_count + 5:
            result.errors.append(
                f"line {line_no}: byte count says {byte_count}, but record has {len(record) - 5} data bytes"
            )
            continue
        if sum(record) & 0xFF:
            result.errors.append(f"line {line_no}: checksum does not match")
            continue
        data = record[4:-1]

        if record_type == 0x00:
            if data:
                start = base + address
                result.spans.append(DataSpan(start, start + len(data) - 1, line_no))
                result.data_bytes += len(data)
                result.data_records += 1
        elif record_type == 0x01:
            if byte_count != 0 or address != 0:
                result.errors.append(f"line {line_no}: malformed end-of-file record")
            eof_seen = True
        elif record_type == 0x02:
            if byte_count != 2 or address != 0:
                result.errors.append(f"line {line_no}: malformed extended segment address record")
            else:
                base = int.from_bytes(data, "big") << 4
        elif record_type == 0x03:
            if byte_count != 4 or address != 0:
                result.errors.append(f"line {line_no}: malformed start segment address record")
            else:
                result.start_address = (int.from_bytes(data[:2], "big") << 4) + int.from_bytes(data[2:], "big")
        elif record_type == 0x04:
            if byte_count != 2 or address != 0:
                result.errors.append(f"line {line_no}: malformed extended linear address record")
            else:
                base = int.from_bytes(data, "big") << 16
        elif record_type == 0x05:
            if byte_count != 4 or address != 0:
                result.errors.append(f"line {line_no}: malformed start linear address record")
            else:
                result.start_address = int.from_bytes(data, "big")
        else:
            result.errors.append(f"line {line_no}: unsupported Intel HEX record type 0x{record_type:02X}")

    if not eof_seen:
        result.errors.append("missing end-of-file record")
    result.errors.extend(result.check_overlaps())
    return result


_SREC_ADDRESS_BYTES = {
    "0": 2, "1": 2, "2": 3, "3": 4,
    "5": 2, "6": 3,
    "7": 4, "8": 3, "9": 2,
}
_SREC_DATA_TYPES = {"1", "2", "3"}
_SREC_START_TYPES = {"7", "8", "9"}
_SREC_COUNT_TYPES = {"5", "6"}


def parse_srec(lines: Iterable[str]) -> AuditResult:
    result = AuditResult(format="Motorola S-record")
    data_record_count = 0
    termination_seen = False

    for line_no, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line:
            continue
        if termination_seen:
            result.errors.append(f"line {line_no}: record appears after termination record")
            continue
        if len(line) < 4 or line[0] != "S" or line[1] not in _SREC_ADDRESS_BYTES:
            result.errors.append(f"line {line_no}: invalid or unsupported S-record type")
            continue
        record = _record_bytes(line[2:], line_no, result)
        if record is None:
            continue
        result.records += 1
        kind = line[1]
        address_bytes = _SREC_ADDRESS_BYTES[kind]
        if not record:
            result.errors.append(f"line {line_no}: record has no byte-count field")
            continue
        count = record[0]
        if count != len(record) - 1:
            result.errors.append(
                f"line {line_no}: byte count says {count}, but record contains {len(record) - 1} following bytes"
            )
            continue
        if count < address_bytes + 1:
            result.errors.append(f"line {line_no}: record is too short for its address and checksum")
            continue
        if sum(record[1:]) & 0xFF != 0xFF:
            result.errors.append(f"line {line_no}: checksum does not match")
            continue
        address = int.from_bytes(record[1:1 + address_bytes], "big")
        data = record[1 + address_bytes:-1]

        if kind in _SREC_DATA_TYPES:
            if data:
                result.spans.append(DataSpan(address, address + len(data) - 1, line_no))
                result.data_bytes += len(data)
                result.data_records += 1
                data_record_count += 1
        elif kind in _SREC_COUNT_TYPES:
            if data:
                result.errors.append(f"line {line_no}: S{kind} record must not contain data")
            if address != data_record_count:
                result.errors.append(
                    f"line {line_no}: S{kind} record declares {address} data records; found {data_record_count}"
                )
        elif kind in _SREC_START_TYPES:
            if data:
                result.errors.append(f"line {line_no}: S{kind} termination record must not contain data")
            result.start_address = address
            termination_seen = True

    if not termination_seen:
        result.errors.append("missing S7, S8, or S9 termination record")
    result.errors.extend(result.check_overlaps())
    return result


def audit_file(path: Path) -> AuditResult:
    text = path.read_text(encoding="ascii", errors="replace").splitlines()
    first = next((line.strip() for line in text if line.strip()), "")
    if first.startswith(":"):
        return parse_ihex(text)
    if first.startswith("S"):
        return parse_srec(text)
    result = AuditResult(format="unknown")
    result.errors.append("could not detect format; expected Intel HEX ':' or Motorola S-record 'S' lines")
    return result

