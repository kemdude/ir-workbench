"""Build a local incident timeline from an OTRF Windows event recording."""

import argparse
import io
import json
import re
import webbrowser
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from zipfile import BadZipFile, ZipFile


TEMPLATE = Path(__file__).with_name("workbench.html")
LOG_SUFFIXES = {".json", ".jsonl", ".ndjson"}
TIMESTAMP_FIELDS = ("@timestamp", "TimeCreated", "UtcTime")
TIMESTAMP_PATTERN = re.compile(
    r"(?P<second>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
    r"(?:[.,](?P<fraction>\d+))?(?P<offset>Z|[+-]\d{2}:?\d{2})?"
)
EVENT_NAMES = {
    "microsoft-windows-sysmon": {
        "1": "Process creation",
        "3": "Network connection",
        "5": "Process termination",
        "7": "Image loaded",
        "11": "File created",
        "22": "DNS query",
    },
    "microsoft-windows-security-auditing": {"4688": "Process creation"},
}


@contextmanager
def open_recording(path):
    if path.suffix.lower() != ".zip":
        with path.open(encoding="utf-8-sig") as lines:
            yield path.name, lines
        return

    with ZipFile(path) as archive:
        members = [
            member for member in archive.infolist()
            if not member.is_dir()
            and PurePosixPath(member.filename).suffix.lower() in LOG_SUFFIXES
            and not member.filename.startswith("__MACOSX/")
        ]
        if len(members) != 1:
            raise ValueError("A recording ZIP must contain exactly one JSON Lines log.")
        member = members[0]
        with archive.open(member) as raw, io.TextIOWrapper(raw, encoding="utf-8-sig") as lines:
            yield member.filename, lines


def event_timestamp(record):
    for field in TIMESTAMP_FIELDS:
        value = record.get(field)
        match = TIMESTAMP_PATTERN.fullmatch(value.strip()) if isinstance(value, str) else None
        if not match:
            continue
        offset = match["offset"]
        if offset is None and field != "UtcTime":
            continue
        if offset is None or offset == "Z":
            offset = "+00:00"
        try:
            second = datetime.fromisoformat(match["second"] + offset).astimezone(timezone.utc)
        except (ValueError, OverflowError):
            continue
        fraction = match["fraction"] or ""
        # Windows timestamps can be more precise than datetime's microseconds.
        display = second.replace(tzinfo=None).isoformat(sep=" ")
        if fraction:
            display += "." + fraction
        return (second, fraction.rstrip("0")), display, field
    return None, None, None


def first_text(record, *fields):
    for field in fields:
        value = record.get(field)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            value = str(value).strip()
            if value and value != "-":
                return value
    return ""


def read_recording(path):
    events = []
    event_types = {}
    with open_recording(path) as (member, lines):
        for line_number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError as error:
                raise ValueError(f"{member}, line {line_number}: invalid JSON event ({error}).") from error
            if not isinstance(record, dict):
                raise ValueError(f"{member}, line {line_number}: expected a JSON event object.")

            sort_key, timestamp, timestamp_field = event_timestamp(record)
            channel = first_text(record, "Channel")
            provider = first_text(record, "SourceName", "ProviderName") or channel
            event_id = first_text(record, "EventID")
            type_key = (channel, provider, event_id)
            if type_key not in event_types:
                event_name = EVENT_NAMES.get(provider.casefold(), {}).get(event_id, "")
                event_types[type_key] = {
                    "key": str(len(event_types) + 1),
                    "channel": channel,
                    "provider": provider,
                    "eventId": event_id,
                    "name": event_name,
                }
            image = first_text(record, "Image", "NewProcessName", "ProcessName", "SourceImage")
            events.append((sort_key, {
                "line": line_number,
                "timestamp": timestamp,
                "timestampField": timestamp_field,
                "type": event_types[type_key]["key"],
                "host": first_text(record, "Hostname", "Computer"),
                "process": re.split(r"[\\/]", image)[-1],
                "image": image,
                "commandLine": first_text(record, "CommandLine"),
                "processGuid": first_text(record, "ProcessGuid"),
                "parentImage": first_text(record, "ParentImage", "ParentProcessName"),
                "parentProcessGuid": first_text(record, "ParentProcessGuid"),
                "raw": json.dumps(record, indent=2, ensure_ascii=False),
            }))

    if not events:
        raise ValueError(f"{member} contains no events.")
    # Python's stable sort preserves source order for ties and undated events.
    events.sort(key=lambda event: (event[0] is None, event[0]))
    return {
        "source": path.name,
        "member": member,
        "types": list(event_types.values()),
        "events": [event for _, event in events],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recording", type=Path, help="OTRF ZIP or an extracted JSON Lines log")
    parser.add_argument("--output", type=Path, default=Path("incident-timeline.html"))
    parser.add_argument("--open", action="store_true", help="open the timeline in your browser")
    args = parser.parse_args()

    try:
        output = args.output.resolve()
        if output in {args.recording.resolve(), TEMPLATE.resolve()}:
            raise ValueError("The output path must differ from the recording and HTML template.")
        recording = read_recording(args.recording)
        template = TEMPLATE.read_text(encoding="utf-8")
        # Escape '<' so recorded data cannot terminate the inert JSON script element.
        payload = json.dumps(recording, ensure_ascii=True).replace("<", r"\u003c")
        output.write_text(template.replace("<!-- RECORDING_DATA -->", payload, 1), encoding="utf-8")
    except (OSError, ValueError, BadZipFile) as error:
        parser.exit(1, f"Could not build timeline: {error}\n")

    print(f"Loaded {len(recording['events']):,} events from {recording['member']}.")
    print(f"Timeline: {output}")
    if args.open and not webbrowser.open(output.as_uri()):
        print("Open the timeline file in your browser.")


if __name__ == "__main__":
    main()
