"""
response actions.

when an anomaly is detected we can do a few things:
  1. log it locally (always)
  2. send an sns alert (if configured)
  3. fire a webhook (slack, teams, whatever)
  4. quarantine the access key by deactivating it via iam api

quarantine is gated behind a flag because deactivating production access keys
on a false positive would be REALLY bad. default is alert-only.
"""

import json
import logging
from datetime import datetime
from pathlib import Path

# boto3 is only needed if youre actually hitting aws apis. import is lazy
# so the cli still works on a machine without aws creds


log = logging.getLogger(__name__)


class Responder:
    """handles alerting and (optionally) quarantine when anomalies are flagged"""

    def __init__(
        self,
        alert_log_path="data/alerts.jsonl",
        sns_topic_arn=None,
        webhook_url=None,
        auto_quarantine=False,
        aws_region="us-east-1",
    ):
        self.alert_log_path = Path(alert_log_path)
        self.sns_topic_arn = sns_topic_arn
        self.webhook_url = webhook_url
        self.auto_quarantine = auto_quarantine
        self.aws_region = aws_region

    def handle(self, result):
        # main entry point - takes a detector result and runs whatever response
        # actions are configured
        if not result.get("is_anomaly", False):
            return

        # always log to local file first - this is the audit trail
        self._log_alert(result)

        if self.sns_topic_arn:
            try:
                self._send_sns(result)
            except Exception as ex:
                log.error(f"sns alert failed: {ex}")

        if self.webhook_url:
            try:
                self._send_webhook(result)
            except Exception as ex:
                log.error(f"webhook failed: {ex}")

        if self.auto_quarantine:
            try:
                self._quarantine(result)
            except Exception as ex:
                log.error(f"quarantine failed: {ex}")

    def _log_alert(self, result):
        # append to a jsonl file. one alert per line so its easy to grep
        # and easy to ingest into a siem later
        self.alert_log_path.parent.mkdir(parents=True, exist_ok=True)

        record = {
            "timestamp": datetime.utcnow().isoformat(),
            "principal": result["principal"],
            "z_score": result.get("z_score", 0),
            "session_start": result.get("session_start"),
            "session_end": result.get("session_end"),
            "event_count": result.get("session_event_count", 0),
            "triggering_factors": result.get("triggering_factors", []),
            "scores": result.get("scores", {}),
        }

        with open(self.alert_log_path, "a") as f:
            f.write(json.dumps(record) + "\n")

    def _send_sns(self, result):
        # publish to sns. boto3 lazy import
        import boto3

        sns = boto3.client("sns", region_name=self.aws_region)

        message = self._format_message(result)
        sns.publish(
            TopicArn=self.sns_topic_arn,
            Subject=f"VESTIGE: anomaly for {result['principal']}",
            Message=message,
        )

    def _send_webhook(self, result):
        # generic webhook - works for slack incoming webhooks, teams, etc
        import urllib.request

        payload = {
            "text": self._format_message(result),
            "principal": result["principal"],
            "z_score": result.get("z_score", 0),
            "triggering_factors": result.get("triggering_factors", []),
        }

        req = urllib.request.Request(
            self.webhook_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        urllib.request.urlopen(req, timeout=5)

    def _quarantine(self, result):
        # disable the access key for the offending iam user.
        # only works if the principal is "user:<username>" - we cant deactivate
        # an assumed role session, we'd have to revoke the role policy instead
        # which is more disruptive. this is a v1 limitation
        import boto3

        principal = result["principal"]
        if not principal.startswith("user:"):
            log.warning(f"cant quarantine non-user principal: {principal}")
            return

        username = principal.split("user:", 1)[1]
        iam = boto3.client("iam", region_name=self.aws_region)

        # list and deactivate all access keys for the user
        keys = iam.list_access_keys(UserName=username)
        for k in keys.get("AccessKeyMetadata", []):
            if k["Status"] == "Active":
                iam.update_access_key(
                    UserName=username,
                    AccessKeyId=k["AccessKeyId"],
                    Status="Inactive",
                )
                log.warning(f"quarantined key {k['AccessKeyId']} for user {username}")

    def _format_message(self, result):
        # pretty format for human-readable alert text
        factors = "\n".join(f"  - {f}" for f in result.get("triggering_factors", []))
        return (
            f"VESTIGE ANOMALY DETECTED\n"
            f"principal: {result['principal']}\n"
            f"z-score: {result.get('z_score', 0):.2f}\n"
            f"session: {result.get('session_start')} -> {result.get('session_end')}\n"
            f"event count: {result.get('session_event_count', 0)}\n"
            f"why:\n{factors}\n"
        )
