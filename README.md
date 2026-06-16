# VESTIGE

**Cloud Identity Behavioral Biometric Engine for AWS**

VESTIGE detects AWS credential compromise by analyzing *how* IAM identities behave over time — not just whether their API calls succeed. Every IAM user and role builds a behavioral fingerprint (active hours, regional access patterns, API call sequences, service usage). When a session drifts from that fingerprint, VESTIGE flags it as a likely compromise and can auto-quarantine the key.

This is open-source cloud UEBA (User and Entity Behavior Analytics) — a category dominated by enterprise products like Exabeam, Vectra AI, and Securonix that cost six figures per year.

## Why this exists

Existing AWS-native tools (GuardDuty, IAM Access Analyzer, CloudTrail Insights) alert on **individual events**: impossible travel, malicious IP hits, unusual API call volume. They don't model the *sequence* and *rhythm* of how a real identity uses AWS.

Stolen credentials look perfectly valid to those tools. The attacker has the access key, signs the requests correctly, and goes about their work. What they *don't* have is the behavioral pattern of the legitimate owner — the time of day they're active, the API call sequences they always run, the services they touch in what order, the user agents they use.

VESTIGE catches that.

## What it does

1. **Ingests** AWS CloudTrail logs (live from S3/CloudWatch or from a local file)
2. **Extracts behavioral features** per IAM principal:
   - Active hour distribution (when do they work?)
   - Active day-of-week distribution
   - Source IP / region patterns
   - User agent fingerprints
   - Service usage frequencies
   - API call n-gram sequences (Markov-style transitions)
   - Inter-call timing distributions
3. **Builds a baseline** per identity using a configurable training window (default: 14 days)
4. **Scores new sessions** against the baseline using a composite drift score across all features
5. **Alerts and responds** — SNS notification, webhook, or auto-quarantine via IAM key deactivation

## Architecture

```
┌─────────────────┐     ┌──────────────┐     ┌──────────────┐
│   CloudTrail    │────▶│   Ingest +   │────▶│   Baseline   │
│   (S3 or file)  │     │   Features   │     │    Store     │
└─────────────────┘     └──────────────┘     └──────────────┘
                                │                     │
                                ▼                     │
                        ┌──────────────┐              │
                        │   Detector   │◀─────────────┘
                        │  (drift z)   │
                        └──────────────┘
                                │
                ┌───────────────┼───────────────┐
                ▼               ▼               ▼
        ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
        │   Dashboard  │ │   SNS Alert  │ │  Quarantine  │
        └──────────────┘ └──────────────┘ └──────────────┘
```

## Quick start

```bash
# install deps
pip install -r requirements.txt

# generate sample cloudtrail data with both normal activity and a fake credential compromise
python generate_sample_data.py

# train baselines on the first 14 days
python run.py train --logs data/cloudtrail_sample.json --window 14

# run detection on day 15+
python run.py detect --logs data/cloudtrail_sample.json

# launch dashboard
python run.py dashboard
# open http://localhost:5000
```

## Detection methodology

For each new session, VESTIGE computes a drift score across these dimensions:

| Feature | Method | Weight |
|---------|--------|--------|
| Active hour | KL divergence vs baseline distribution | 0.20 |
| Day-of-week | KL divergence vs baseline distribution | 0.10 |
| Source IP / region | Set membership + entropy delta | 0.20 |
| User agent | Set membership | 0.10 |
| API n-gram sequences | Markov transition probability | 0.25 |
| Service mix | Cosine distance vs baseline vector | 0.15 |

The composite score is converted to a z-score. Sessions scoring above the configured threshold (default 3.0) trigger an alert.

## Project structure

```
vestige/
├── README.md
├── requirements.txt
├── run.py                       # cli entry point
├── generate_sample_data.py      # creates realistic cloudtrail logs for demos
├── vestige/
│   ├── ingest.py                # cloudtrail parsing
│   ├── features.py              # feature extraction per principal
│   ├── baseline.py              # baseline builder + storage
│   ├── detector.py              # drift scoring + anomaly detection
│   ├── response.py              # alerting + quarantine actions
│   └── dashboard.py             # flask web dashboard
├── templates/dashboard.html
├── static/style.css
└── data/                        # baselines + sample logs land here
```

## Tech stack

- Python 3.10+
- boto3 (CloudTrail + IAM SDK)
- scikit-learn (statistical modeling)
- numpy / scipy (KL divergence, distributions)
- Flask (dashboard)

## Roadmap

- [ ] Native CloudWatch Logs Insights query mode
- [ ] Multi-account support via AWS Organizations
- [ ] LSTM-based sequence modeling for long-range API patterns
- [ ] Slack / PagerDuty integration
- [ ] Terraform module for one-command deployment

## License

MIT
