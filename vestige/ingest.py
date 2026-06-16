"""
cloudtrail log ingestion.

reads cloudtrail events from either a local json file or directly from s3.
cloudtrail events are nested kinda weird so this normalizes them into flat dicts
that the rest of the pipeline can use.
"""

import json
import gzip
from datetime import datetime
from pathlib import Path
from dateutil import parser as dateparser


# fields we actually care about from cloudtrail. theres a lot more but most of
# it is noise for behavioral analysis
RELEVANT_FIELDS = [
    "eventTime",
    "eventName",
    "eventSource",
    "awsRegion",
    "sourceIPAddress",
    "userAgent",
    "userIdentity",
    "readOnly",
    "errorCode",
]


def _extract_principal(event):
    # the actual identity (user or role) is buried in userIdentity. for assumed
    # roles we want the session name not just the role name otherwise everyone
    # who assumes a role looks like the same person
    ui = event.get("userIdentity", {})
    if not ui:
        return "unknown"

    identity_type = ui.get("type", "unknown")

    if identity_type == "IAMUser":
        return f"user:{ui.get('userName', 'unknown')}"

    if identity_type == "AssumedRole":
        # session name is usually after the slash in the arn
        arn = ui.get("arn", "")
        if "/" in arn:
            session = arn.split("/")[-1]
            role = arn.split("/")[-2] if len(arn.split("/")) > 2 else "unknown"
            return f"role:{role}/{session}"
        return f"role:{ui.get('arn', 'unknown')}"

    if identity_type == "Root":
        return "root"

    # fallback - anything else (federated, samluser, etc)
    return f"{identity_type.lower()}:{ui.get('arn', 'unknown')}"


def _normalize(event):
    # flatten one cloudtrail event into something we can work with
    return {
        "timestamp": dateparser.parse(event["eventTime"]),
        "principal": _extract_principal(event),
        "event_name": event.get("eventName", ""),
        "event_source": event.get("eventSource", ""),
        "region": event.get("awsRegion", ""),
        "source_ip": event.get("sourceIPAddress", ""),
        "user_agent": event.get("userAgent", ""),
        "read_only": event.get("readOnly", True),
        "error_code": event.get("errorCode"),
    }


def load_cloudtrail(path):
    """
    load events from a file. supports plain json, json lines, and gzipped json.
    cloudtrail can dump logs in different formats depending on if youre pulling
    from s3 or the console so we try to handle both.
    """
    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(f"no log file at {path}")

    # handle gzip if needed - s3 dumps are usually .json.gz
    if path.suffix == ".gz":
        opener = lambda: gzip.open(path, "rt", encoding="utf-8")
    else:
        opener = lambda: open(path, "r", encoding="utf-8")

    with opener() as f:
        content = f.read()

    # cloudtrail "Records" wrapper format vs jsonl
    try:
        data = json.loads(content)
        if isinstance(data, dict) and "Records" in data:
            raw_events = data["Records"]
        elif isinstance(data, list):
            raw_events = data
        else:
            raw_events = [data]
    except json.JSONDecodeError:
        # try jsonl - one event per line
        raw_events = [json.loads(line) for line in content.splitlines() if line.strip()]

    # normalize everything and sort by time. sorting matters because we build
    # sequences and timing features
    normalized = [_normalize(e) for e in raw_events]
    normalized.sort(key=lambda e: e["timestamp"])

    return normalized


def filter_by_time(events, start=None, end=None):
    # helper to slice events by date range. useful for splitting training data
    # vs detection data
    out = events
    if start is not None:
        if isinstance(start, str):
            start = dateparser.parse(start)
        out = [e for e in out if e["timestamp"] >= start]
    if end is not None:
        if isinstance(end, str):
            end = dateparser.parse(end)
        out = [e for e in out if e["timestamp"] <= end]
    return out


def group_by_principal(events):
    # group events by who did them. used everywhere downstream
    groups = {}
    for e in events:
        p = e["principal"]
        if p not in groups:
            groups[p] = []
        groups[p].append(e)
    return groups
