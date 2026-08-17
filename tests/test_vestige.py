"""
basic tests. not full coverage - just smoke tests to make sure the pipeline
works end to end. run with: python -m pytest tests/
"""

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vestige.ingest import load_cloudtrail, group_by_principal
from vestige.features import FeatureExtractor, session_window
from vestige.baseline import BaselineStore
from vestige.detector import Detector
from vestige.dashboard import create_app


# helper to make a quick fake event
def _event(principal_name, event_name, hour=12, ip="1.2.3.4", service="ec2"):
    return {
        "eventVersion": "1.08",
        "eventTime": f"2026-05-01T{hour:02d}:00:00Z",
        "eventName": event_name,
        "eventSource": f"{service}.amazonaws.com",
        "awsRegion": "us-east-1",
        "sourceIPAddress": ip,
        "userAgent": "aws-cli/2.0",
        "readOnly": True,
        "userIdentity": {
            "type": "IAMUser",
            "userName": principal_name,
            "arn": f"arn:aws:iam::123456789012:user/{principal_name}",
        },
    }


def test_load_cloudtrail():
    # make a temp file with a few events and make sure ingest works
    events = [_event("alice", "DescribeInstances"), _event("alice", "ListBuckets")]
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump({"Records": events}, f)
        path = f.name

    loaded = load_cloudtrail(path)
    assert len(loaded) == 2
    assert loaded[0]["principal"] == "user:alice"


def test_feature_extraction():
    events = [_event("alice", "DescribeInstances", hour=10) for _ in range(5)]
    events.extend([_event("alice", "RunInstances", hour=11) for _ in range(3)])

    # use the real ingest pipeline so we get normalized events
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump({"Records": events}, f)
        path = f.name
    normalized = load_cloudtrail(path)

    extractor = FeatureExtractor()
    fp = extractor.extract(normalized)

    assert fp["event_count"] == 8
    assert "1.2.3.4" in fp["source_ips"]
    assert "ec2" in fp["service_dist"]


def test_baseline_and_detect():
    # simulate a normal user with realistic api call sequences then an
    # anomalous session that should obviously trigger
    normal_apis = [
        ("DescribeInstances", "ec2", True),
        ("DescribeVolumes", "ec2", True),
        ("DescribeSecurityGroups", "ec2", True),
        ("ListBuckets", "s3", True),
        ("GetObject", "s3", True),
    ]

    normal = []
    # build a solid baseline - normal work hours 9-17, same ip, same apis
    for day in range(5):
        for hour in range(9, 17):
            for api, service, ro in normal_apis:
                ev = _event("alice", api, hour=hour, ip="10.0.0.1", service=service)
                ev["eventTime"] = f"2026-05-{day+1:02d}T{hour:02d}:00:00Z"
                normal.append(ev)

    # anomalous session: different ip, 3am, recon apis the user never runs
    weird = []
    for i, api in enumerate(["ListUsers", "ListAccessKeys", "CreateAccessKey",
                              "AttachUserPolicy", "GetAccountAuthorizationDetails"]):
        ev = _event("alice", api, hour=3, ip="185.220.101.42", service="iam")
        ev["eventTime"] = f"2026-05-10T03:{i:02d}:00Z"
        ev["userAgent"] = "curl/7.0"
        weird.append(ev)

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump({"Records": normal + weird}, f)
        path = f.name

    events = load_cloudtrail(path)

    # build baseline from the normal stuff only
    store = BaselineStore(tempfile.mktemp(suffix=".pkl"))
    store.build(events[: len(normal)], window_days=365)
    assert "user:alice" in store.all_principals()

    # detect on just the anomalous session
    detector = Detector(store, threshold=2.0)
    weird_normalized = events[len(normal):]
    result = detector.score_session("user:alice", weird_normalized)

    assert result["z_score"] > 2.0, f"expected anomaly but got z={result['z_score']}"
    assert len(result["triggering_factors"]) > 0


def test_dashboard_visualization_data_and_markup(tmp_path):
    events = [_event("alice", "DescribeInstances", hour=hour) for hour in range(9, 19)]
    cloudtrail_path = tmp_path / "events.json"
    cloudtrail_path.write_text(json.dumps({"Records": events}))

    store_path = tmp_path / "baselines.pkl"
    store = BaselineStore(store_path)
    store.build(load_cloudtrail(cloudtrail_path), window_days=14)
    store.save()

    alerts_path = tmp_path / "alerts.jsonl"
    alerts_path.write_text(json.dumps({
        "principal": "user:alice",
        "z_score": 3.5,
        "session_start": "2026-05-12T03:00:00+00:00",
        "scores": {"hour": 1.0, "ip": 0.5},
    }) + "\n")

    client = create_app(store_path, alerts_path).test_client()
    page = client.get("/")
    detail = client.get("/api/principal/user:alice")
    alerts = client.get("/api/alerts")

    assert page.status_code == 200
    assert b'id="fingerprint-chart"' in page.data
    assert b'class="contribution-chart"' in page.data
    assert detail.status_code == 200
    assert len(detail.get_json()["hour_dist"]) == 24
    assert alerts.get_json()[0]["scores"]["hour"] == 1.0
