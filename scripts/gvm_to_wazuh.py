#!/usr/bin/env python3

import argparse
import json
import math
import sys
from typing import Iterable, Iterator, Mapping, TextIO


def find_value(record: Mapping[str, object], *keys: str) -> object | None:
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return None


def iter_records(value: object) -> Iterator[Mapping[str, object]]:
    if isinstance(value, list):
        for index, item in enumerate(value):
            if not isinstance(item, Mapping):
                raise ValueError(f"report result at index {index} is not an object")
            yield from iter_records(item)
        return

    if not isinstance(value, Mapping):
        raise ValueError("report must be a JSON object or array")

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

    if any(key in value for key in ("host", "hostname", "host_ip", "target", "nvt", "nvt_name")):
        yield value
        return

    raise ValueError(
        "unsupported report structure; expected a report/results object or a finding "
        "with host and NVT fields"
    )


def normalize_severity(value: object) -> str:
    if value is None:
        return "Log"

    if isinstance(value, bool):
        raise ValueError("severity must be a label or numeric CVSS score")

    numeric_value: float | None = None
    if isinstance(value, (int, float)):
        numeric_value = float(value)
    elif isinstance(value, str):
        try:
            numeric_value = float(value.strip())
        except ValueError:
            pass

    if numeric_value is not None:
        if not math.isfinite(numeric_value):
            raise ValueError("severity must be a finite number")
        cvss = numeric_value
        if cvss >= 9.0:
            return "Critical"
        if cvss >= 7.0:
            return "High"
        if cvss >= 4.0:
            return "Medium"
        if cvss > 0.0:
            return "Low"
        return "Log"

    text = str(value).strip().lower()
    severities = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "moderate": "Medium",
        "low": "Low",
        "log": "Log",
    }
    return severities.get(text, "Log")


def nested_mapping(value: object) -> Mapping[str, object] | None:
    return value if isinstance(value, Mapping) else None


def text_value(value: object, field: str, *, required: bool = False) -> str:
    if value is None:
        text = ""
    elif isinstance(value, (Mapping, list, bool)):
        raise ValueError(f"{field} must be a string or number")
    else:
        text = str(value).strip()
    if required and not text:
        raise ValueError(f"finding is missing {field}")
    return text


def cvss_value(record: Mapping[str, object]) -> object:
    value = find_value(record, "cvss", "cvss_base", "cvss_base_score", "cvss_score", "score")
    if value is not None:
        return value

    nvt = nested_mapping(record.get("nvt"))
    if nvt:
        return find_value(nvt, "cvss", "cvss_base", "cvss_base_score", "cvss_score", "score")
    return "0"


def normalize_record(record: Mapping[str, object]) -> dict[str, object]:
    nvt = nested_mapping(record.get("nvt"))
    host = nested_mapping(record.get("host"))

    name = find_value(record, "nvt_name", "name", "title")
    if name is None and nvt:
        name = find_value(nvt, "name", "title")

    hostname = find_value(record, "host", "hostname", "host_ip", "target")
    if isinstance(hostname, Mapping):
        hostname = find_value(hostname, "name", "ip", "hostname", "__text")
    if hostname is None and host:
        hostname = find_value(host, "name", "ip", "hostname", "__text")

    cvss = cvss_value(record)
    severity = find_value(record, "severity", "threat")
    if severity is None and nvt:
        severity = find_value(nvt, "severity", "threat")

    hostname = text_value(hostname, "host", required=True)
    name = text_value(name, "NVT name", required=True)
    cvss = text_value(cvss, "CVSS score")

    return {
        "scanner": "OpenVAS",
        "severity": normalize_severity(severity if severity is not None else cvss),
        "host": hostname,
        "nvt_name": name,
        "cvss": cvss,
    }


def convert(data: object) -> Iterator[dict[str, object]]:
    for record in iter_records(data):
        yield normalize_record(record)


def load_input(stream: TextIO) -> object:
    try:
        return json.load(stream, parse_constant=reject_json_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON input: {exc}") from exc


def reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def write_output(records: Iterable[dict[str, object]], stream: TextIO) -> None:
    for record in records:
        json.dump(record, stream, ensure_ascii=False, allow_nan=False)
        stream.write("\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert Greenbone/GVM JSON report findings to Wazuh NDJSON."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="JSON report export file (default: stdin)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="-",
        help="Wazuh NDJSON file (default: stdout)",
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

        records = list(convert(data))
        if args.output == "-":
            write_output(records, sys.stdout)
        else:
            with open(args.output, "w", encoding="utf-8") as output_stream:
                write_output(records, output_stream)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())