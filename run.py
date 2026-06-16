"""
vestige cli.

three commands:
  train    - build baselines from a cloudtrail log
  detect   - run anomaly detection against existing baselines
  dashboard - launch the flask web ui
"""

import click

from vestige.ingest import load_cloudtrail
from vestige.baseline import BaselineStore
from vestige.detector import Detector
from vestige.response import Responder


@click.group()
def cli():
    """VESTIGE - cloud identity behavioral biometric engine"""
    pass


@cli.command()
@click.option("--logs", required=True, help="path to cloudtrail json file")
@click.option("--window", default=14, help="training window in days")
@click.option("--out", default="data/baselines.pkl", help="where to save baselines")
def train(logs, window, out):
    """build behavioral baselines from cloudtrail logs"""
    click.echo(f"loading events from {logs}...")
    events = load_cloudtrail(logs)
    click.echo(f"  loaded {len(events)} events")

    click.echo(f"building baselines from first {window} days...")
    store = BaselineStore(out)
    store.build(events, window_days=window)

    summary = store.summary()
    click.echo(f"  built baselines for {summary['principal_count']} principals:")
    for p in summary["principals"]:
        click.echo(
            f"    - {p['name']}: {p['training_events']} events, "
            f"{p['ip_count']} ips, {p['region_count']} regions"
        )

    store.save()
    click.echo(f"baselines saved to {out}")


@cli.command()
@click.option("--logs", required=True, help="path to cloudtrail json file")
@click.option("--baselines", default="data/baselines.pkl", help="path to baselines")
@click.option("--threshold", default=3.0, help="z-score threshold for alerts")
@click.option("--webhook", default=None, help="optional webhook url for alerts")
@click.option("--sns", default=None, help="optional sns topic arn for alerts")
@click.option("--quarantine", is_flag=True, help="auto-disable iam keys on anomaly")
def detect(logs, baselines, threshold, webhook, sns, quarantine):
    """run anomaly detection against existing baselines"""
    click.echo(f"loading events from {logs}...")
    events = load_cloudtrail(logs)
    click.echo(f"  loaded {len(events)} events")

    click.echo(f"loading baselines from {baselines}...")
    store = BaselineStore(baselines)
    if not store.load():
        click.echo("  no baselines found - run 'train' first", err=True)
        return
    click.echo(f"  loaded baselines for {len(store.all_principals())} principals")

    detector = Detector(store, threshold=threshold)
    responder = Responder(
        sns_topic_arn=sns,
        webhook_url=webhook,
        auto_quarantine=quarantine,
    )

    click.echo("running detection...")
    results = detector.scan_events(events)

    anomalies = [r for r in results if r.get("is_anomaly")]
    click.echo(f"\n  scanned {len(results)} sessions, found {len(anomalies)} anomalies\n")

    if anomalies:
        click.echo("=" * 70)
        for r in anomalies[:10]:  # top 10 only in cli output
            click.echo(
                f"\n  [{r['z_score']:.2f}z]  {r['principal']}"
            )
            click.echo(
                f"    session: {r['session_start']} -> {r['session_end']}"
            )
            click.echo(f"    {r['session_event_count']} events")
            for factor in r.get("triggering_factors", []):
                click.echo(f"      → {factor}")
            responder.handle(r)
        click.echo("\n" + "=" * 70)
    else:
        click.echo("  no anomalies found.")


@cli.command()
@click.option("--baselines", default="data/baselines.pkl", help="path to baselines")
@click.option("--alerts", default="data/alerts.jsonl", help="path to alerts log")
@click.option("--port", default=5000, help="port to run on")
@click.option("--host", default="127.0.0.1", help="host to bind")
def dashboard(baselines, alerts, port, host):
    """launch the flask web dashboard"""
    from vestige.dashboard import create_app

    app = create_app(baseline_path=baselines, alerts_path=alerts)
    click.echo(f"dashboard running at http://{host}:{port}")
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    cli()
