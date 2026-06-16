"""
generate sample cloudtrail logs for demos.

creates ~3 weeks of realistic activity for several fake iam users. the first
14 days are "normal" - each user has their own pattern (work hours, regions,
api habits). then on day 15+ we inject a fake credential compromise - same
access key but used from a different ip, different country, at unusual hours,
running api calls the real user never does.

this gives vestige something to detect during the demo. saves to
data/cloudtrail_sample.json.
"""

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path


# fake users - each has a behavioral profile that the generator simulates
USERS = [
    {
        "name": "alice-devops",
        "type": "IAMUser",
        "active_hours": list(range(8, 18)),       # 8am-6pm
        "active_days": [0, 1, 2, 3, 4],            # mon-fri
        "ips": ["54.231.10.42", "54.231.10.43"],   # office network
        "user_agents": ["aws-cli/2.15.0"],
        "regions": ["us-east-1", "us-west-2"],
        "service_mix": {"ec2": 0.4, "s3": 0.2, "iam": 0.1, "logs": 0.2, "cloudformation": 0.1},
        "events_per_day": 80,
    },
    {
        "name": "bob-data-eng",
        "type": "IAMUser",
        "active_hours": list(range(9, 19)),
        "active_days": [0, 1, 2, 3, 4],
        "ips": ["72.21.91.29"],
        "user_agents": ["aws-cli/2.15.0", "boto3/1.34.0"],
        "regions": ["us-east-1"],
        "service_mix": {"s3": 0.3, "glue": 0.2, "athena": 0.2, "redshift": 0.2, "lambda": 0.1},
        "events_per_day": 120,
    },
    {
        "name": "charlie-sre",
        "type": "IAMUser",
        # sre is on call - active at weird hours sometimes
        "active_hours": list(range(0, 24)),
        "active_days": [0, 1, 2, 3, 4, 5, 6],
        "ips": ["52.94.236.5", "52.94.236.6"],
        "user_agents": ["aws-cli/2.15.0", "Terraform/1.7.0"],
        "regions": ["us-east-1", "us-west-2", "eu-west-1"],
        "service_mix": {"ec2": 0.2, "rds": 0.2, "cloudwatch": 0.2, "logs": 0.2, "lambda": 0.2},
        "events_per_day": 100,
    },
    {
        "name": "diana-analyst",
        "type": "IAMUser",
        "active_hours": list(range(8, 17)),
        "active_days": [0, 1, 2, 3, 4],
        "ips": ["100.24.55.91"],
        "user_agents": ["Mozilla/5.0 aws-internal/3"],   # console user
        "regions": ["us-east-1"],
        "service_mix": {"s3": 0.4, "athena": 0.3, "quicksight": 0.2, "glue": 0.1},
        "events_per_day": 50,
    },
]


# api calls per service. used to generate realistic event names. these are
# weighted toward read-heavy patterns since most real activity is reads
SERVICE_APIS = {
    "ec2": [
        ("DescribeInstances", True), ("DescribeInstances", True), ("DescribeInstances", True),
        ("DescribeSecurityGroups", True), ("DescribeVolumes", True),
        ("RunInstances", False), ("StopInstances", False), ("StartInstances", False),
        ("CreateTags", False), ("DescribeImages", True),
    ],
    "s3": [
        ("ListBuckets", True), ("ListObjects", True), ("ListObjects", True),
        ("GetObject", True), ("GetObject", True), ("GetObject", True),
        ("PutObject", False), ("HeadBucket", True), ("GetBucketLocation", True),
    ],
    "iam": [
        ("ListUsers", True), ("GetUser", True), ("ListRoles", True),
        ("GetRole", True), ("ListAttachedRolePolicies", True),
    ],
    "logs": [
        ("DescribeLogGroups", True), ("FilterLogEvents", True), ("GetLogEvents", True),
        ("PutLogEvents", False), ("CreateLogStream", False),
    ],
    "cloudformation": [
        ("DescribeStacks", True), ("ListStacks", True), ("GetTemplate", True),
        ("UpdateStack", False), ("CreateStack", False),
    ],
    "glue": [
        ("GetTables", True), ("GetTable", True), ("GetDatabases", True),
        ("StartJobRun", False), ("GetJobRun", True),
    ],
    "athena": [
        ("StartQueryExecution", False), ("GetQueryExecution", True),
        ("GetQueryResults", True), ("ListQueryExecutions", True),
    ],
    "redshift": [
        ("DescribeClusters", True), ("DescribeClusterSnapshots", True),
        ("ModifyCluster", False),
    ],
    "lambda": [
        ("ListFunctions", True), ("GetFunction", True), ("InvokeFunction", False),
        ("UpdateFunctionCode", False),
    ],
    "rds": [
        ("DescribeDBInstances", True), ("DescribeDBSnapshots", True),
        ("CreateDBSnapshot", False), ("ModifyDBInstance", False),
    ],
    "cloudwatch": [
        ("GetMetricData", True), ("ListMetrics", True), ("PutMetricAlarm", False),
    ],
    "quicksight": [
        ("ListDashboards", True), ("DescribeDashboard", True), ("GetDashboardEmbedUrl", True),
    ],
}


# apis a credential thief would typically call. recon + persistence flavor.
# these are the kinds of calls that scream "im trying to escalate"
ATTACK_APIS = [
    ("iam", "ListUsers", True),
    ("iam", "ListAccessKeys", True),
    ("iam", "ListAttachedUserPolicies", True),
    ("iam", "GetAccountAuthorizationDetails", True),
    ("iam", "CreateUser", False),
    ("iam", "CreateAccessKey", False),
    ("iam", "AttachUserPolicy", False),
    ("s3", "ListBuckets", True),
    ("s3", "ListObjects", True),
    ("s3", "GetObject", True),
    ("sts", "GetCallerIdentity", True),
    ("ec2", "DescribeInstances", True),
    ("secretsmanager", "ListSecrets", True),
    ("secretsmanager", "GetSecretValue", True),
]


def _pick_service(user):
    # weighted random pick from the users service mix
    services = list(user["service_mix"].keys())
    weights = list(user["service_mix"].values())
    return random.choices(services, weights=weights)[0]


def _make_event(user, timestamp, service, api_name, read_only, region=None, ip=None, ua=None):
    # build a cloudtrail event dict. real cloudtrail has way more fields but
    # these are the ones our detector uses
    return {
        "eventVersion": "1.08",
        "eventTime": timestamp.isoformat().replace("+00:00", "Z"),
        "eventName": api_name,
        "eventSource": f"{service}.amazonaws.com",
        "awsRegion": region or random.choice(user["regions"]),
        "sourceIPAddress": ip or random.choice(user["ips"]),
        "userAgent": ua or random.choice(user["user_agents"]),
        "readOnly": read_only,
        "userIdentity": {
            "type": user["type"],
            "userName": user["name"],
            "arn": f"arn:aws:iam::123456789012:user/{user['name']}",
            "accountId": "123456789012",
            "principalId": f"AIDAEXAMPLE{user['name'].upper()}",
        },
    }


def _generate_normal_day(user, day_date):
    # generate one days worth of normal activity for a user
    events = []

    if day_date.weekday() not in user["active_days"]:
        # not their working day - maybe a few events still (people check stuff)
        n_events = random.randint(0, 5)
    else:
        # normal day - jittered around their daily average
        n_events = max(0, int(random.gauss(user["events_per_day"], user["events_per_day"] * 0.2)))

    for _ in range(n_events):
        hour = random.choice(user["active_hours"])
        minute = random.randint(0, 59)
        second = random.randint(0, 59)
        ts = day_date.replace(hour=hour, minute=minute, second=second, tzinfo=timezone.utc)

        service = _pick_service(user)
        # pick an api for that service
        api_list = SERVICE_APIS.get(service, [("GetCallerIdentity", True)])
        api_name, read_only = random.choice(api_list)

        events.append(_make_event(user, ts, service, api_name, read_only))

    return events


def _generate_attack_session(user, day_date):
    # this is the bad guy. uses the same access key as the user but everything
    # else is different - foreign ip, weird hours, different user agent, and
    # running recon + privilege escalation apis
    events = []

    # attacker ip (russia / tor exit-ish range)
    attacker_ip = "185.220.101.42"
    attacker_ua = "Boto3/1.28.0 Python/3.9.7 Linux/5.15.0"
    attacker_region = "us-east-1"  # they target the main region

    # they work at 3am the user's time - definitely unusual
    start = day_date.replace(hour=3, minute=12, second=0, tzinfo=timezone.utc)

    # ~25 calls in a burst over ~15 min. attackers move fast
    for i in range(28):
        ts = start + timedelta(seconds=random.randint(10, 35) * i)
        service, api_name, read_only = random.choice(ATTACK_APIS)
        events.append(_make_event(
            user, ts, service, api_name, read_only,
            region=attacker_region, ip=attacker_ip, ua=attacker_ua,
        ))

    return events


def main():
    # 21 days total. first 14 = training. then days 15-21 have normal activity
    # plus one attack session embedded on day 17
    out_path = Path("data/cloudtrail_sample.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    start = datetime(2026, 5, 1, tzinfo=timezone.utc)

    all_events = []

    for day in range(21):
        day_date = start + timedelta(days=day)
        for user in USERS:
            day_events = _generate_normal_day(user, day_date)
            all_events.extend(day_events)

        # inject the attack on day 17, targeting alice's credentials
        if day == 17:
            alice = USERS[0]
            attack_events = _generate_attack_session(alice, day_date)
            all_events.extend(attack_events)
            print(f"  [day 17] injected {len(attack_events)} attack events as {alice['name']}")

    # sort by time
    all_events.sort(key=lambda e: e["eventTime"])

    # wrap in cloudtrail records format
    output = {"Records": all_events}

    with open(out_path, "w") as f:
        json.dump(output, f, indent=2)

    print(f"\n  generated {len(all_events)} total events across {len(USERS)} principals")
    print(f"  saved to {out_path}")
    print(f"\n  next:")
    print(f"    python run.py train --logs {out_path}")
    print(f"    python run.py detect --logs {out_path}")
    print(f"    python run.py dashboard")


if __name__ == "__main__":
    main()
