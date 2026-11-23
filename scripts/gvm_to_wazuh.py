#!/usr/bin/env python3

import argparse
import json
import sys
from typing import Iterable, Iterator, Mapping, TextIO

def find_value(record: Mapping[str, object], *keys: str) -> object | None:
    for key in keys:
        if key in record:
            return record[key]
    return None


def nested_mapping(value: object) -> Mapping[str, object] | None:
    if isinstance(value, Mapping):
        return value
    return None


def iter_records(value: object) -> Iterator[Mapping[str, object]]:
    if isinstance(value, list):
        for item in value:
            yield from iter_records(item)
        return

    if not isinstance(value, Mapping):
        return

    for container_key in ("results", "vulnerabilities", "result", "vulnerability"):
        container = value.get(container_key)
        if container is not None:
            yield from iter_records(container)
            return

    for report_key in ("report", "reports"):
        report = value.get(report_key)
        if report is not None:
            yield from iter_records(report)
            return

    yield value


def normalize_severity(value: object) -> str:
    if value is None:
        return "Log"

    if isinstance(value, (int, float)):
        cvss = float(value)
        if cvss >= 9.0:
            return "Critical"
        if cvss >= 7.0:
            return "High"
        if cvss >= 4.0:
            return "Medium"
        if cvss > 0.0:
            return "Low"
        return "Log"

    text = str(value).strip()
    return text.title() if text else "Log"


def cvss_value(record: Mapping[str, object]) -> object:
    value = find_value(record, "cvss", "cvss_base", "cvss_score", "score")
    if value is not None:
        return value

    nvt = nested_mapping(record.get("nvt"))
    if nvt:
        return find_value(nvt, "cvss", "cvss_base", "cvss_score", "score")
    return "0"


def normalize_record(record: Mapping[str, object]) -> dict[str, object]:
    nvt = nested_mapping(record.get("nvt"))
    host = nested_mapping(record.get("host"))

    name = find_value(record, "nvt_name", "name", "title")
    if name is None and nvt:
        name = find_value(nvt, "name", "title")

    hostname = find_value(record, "host", "hostname", "host_ip", "target")
    if isinstance(hostname, Mapping):
        hostname = find_value(hostname, "name", "ip", "hostname")
    if hostname is None and host:
        hostname = find_value(host, "name", "ip", "hostname")

    cvss = cvss_value(record)
    severity = find_value(record, "severity", "threat")
    if severity is None and nvt:
        severity = find_value(nvt, "severity", "threat")

    return {
        "scanner": "OpenVAS",
        "severity": normalize_severity(severity if severity is not None else cvss),
        "host": str(hostname or ""),
        "nvt_name": str(name or ""),
        "cvss": str(cvss),
    }


def convert(data: object) -> Iterator[dict[str, object]]:
    for record in iter_records(data):
        yield normalize_record(record)


def load_input(stream: TextIO) -> object:
    try:
        return json.load(stream)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON input: {exc}") from exc


def write_output(records: Iterable[dict[str, object]], stream: TextIO) -> None:
    for record in records:
        json.dump(record, stream, ensure_ascii=False)
        stream.write("\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert Greenbone/OpenVAS JSON reports to Wazuh JSON lines."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="input JSON file (default: stdin)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="-",
        help="output JSON-lines file (default: stdout)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        if args.input == "-":
            data = load_input(sys.stdin)
        else:
            with open(args.input, "r", encoding="utf-8") as input_stream:
                data = load_input(input_stream)

        if args.output == "-":
            write_output(convert(data), sys.stdout)
        else:
            with open(args.output, "w", encoding="utf-8") as output_stream:
                write_output(convert(data), output_stream)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())