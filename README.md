# vestige

cloud identity behavioral biometric engine for aws.

been working on this on and off for a while, finally got it to a point where it actually works end-to-end so im pushing it up. still very much a work in progress — im actively adding stuff. expect commits.

---

## what it does

most aws security tools answer "is this credential valid?". vestige answers "is the person using this credential actually the person who owns it?"

it watches cloudtrail, builds a behavioral profile for every iam principal (when they work, where they connect from, what apis they call and in what order, etc), and flags sessions that drift too far from that profile. the idea is that even if an attacker has a perfectly valid access key, they wont match the rhythm of how the real user uses it.

basically a poor-mans exabeam / vectra / securonix but scoped tight to aws and open source.

---

## the problem in 30 seconds

guardduty and iam access analyzer alert on individual events — impossible travel, malicious ip, unusual call volume. attackers know this and adapt:

- use a vpn in the same country → impossible travel doesnt fire
- use a residential proxy → ip reputation lookups come back clean
- pace their calls slowly → no volume spike

what they cant fake is the *sequence and rhythm* of how the real owner uses the account. devs who always run `describeinstances` before `runinstances`. analysts who only ever touch s3 + athena. an sre whose user-agent string is always terraform. the moment an attacker uses that key, the pattern breaks.

vestige is built around that observation.

---

## how it works

```
   cloudtrail logs
         │
         ▼
  ┌────────────────┐
  │  ingest +      │   parse json, normalize, group by principal
  │  normalize     │
  └────────────────┘
         │
         ▼
  ┌────────────────┐
  │  feature       │   per principal:
  │  extractor     │     • hour-of-day distribution
  │                │     • day-of-week distribution
  │                │     • source ip set
  │                │     • region weights
  │                │     • user-agent set
  │                │     • service usage vector
  │                │     • api ngram transitions
  │                │     • inter-call timing
  └────────────────┘
         │
    ┌────┴────┐
    ▼         ▼
  train      detect
   │           │
   ▼           ▼
 baseline    score session vs baseline
  store        │
               ▼
         composite drift z-score
               │
       ┌───────┴────────┐
       ▼                ▼
    above            below
    threshold        threshold
       │                │
       ▼                ▼
    alert            ignore
   + log
   + sns / webhook
   + (optional) auto-disable key via iam api
```

---

## scoring breakdown

each session gets scored on 9 features. weighted sum → divided by a calibration constant → z-score.

```
feature              method                              weight
─────────────────────────────────────────────────────────────────
hour-of-day          kl divergence vs baseline           0.15  ████████
day-of-week          kl divergence vs baseline           0.08  ████
source ip            novel-ip ratio                      0.22  ███████████
region               total variation distance            0.10  █████
user agent           novel-ua ratio                      0.10  █████
service mix          cosine distance                     0.12  ██████
api ngrams           markov transition surprise          0.18  █████████
error rate           absolute delta                      0.03  ██
write ratio          absolute delta                      0.02  █
```

ngrams + ip + hour are the three strongest signals in my testing. ngrams especially — attackers run completely different api patterns than legit users no matter how careful they are.

---

## quick start

```bash
# 1. install
pip install -r requirements.txt

# 2. generate sample data (3 weeks of activity for 4 fake users
#    with a credential compromise injected on day 17)
python generate_sample_data.py

# 3. train baselines on days 1-14
python run.py train --logs data/cloudtrail_sample.json --window 14

# 4. run detection across the whole dataset
python run.py detect --logs data/cloudtrail_sample.json

# 5. dashboard
python run.py dashboard
# open http://localhost:5000
```

---

## what a detection looks like

real output from the included demo:

```
$ python run.py detect --logs data/cloudtrail_sample.json

loading events from data/cloudtrail_sample.json...
  loaded 5988 events
loading baselines from data/baselines.pkl...
  loaded baselines for 4 principals
running detection...

  scanned 614 sessions, found 1 anomalies

======================================================================

  [3.67z]  user:alice-devops
    session: 2026-05-18T03:12:00+00:00 -> 2026-05-18T03:24:09+00:00
    28 events
      → new source ip(s): 185.220.101.42
      → new user agent(s): Boto3
      → unusual time of day (active at hr 3, normally hr 8)
      → api call sequence differs from learned patterns
      → service usage mix differs from baseline

======================================================================
```

so: 1 alert out of 614 sessions, no false positives, and the one alert is the actual injected compromise. all five expected behavioral signals fired.

---

## feature contribution for the caught attack

how each feature contributed to the z-score on that session:

```
ip novelty        ████████████████████  1.00
user-agent        ████████████████████  1.00
ngram surprise    ████████████████████  1.00
hour-of-day       ███████████████░░░░░  0.74 (normalized)
service mix       ████████████░░░░░░░░  0.59
region drift      ██████████░░░░░░░░░░  0.51
dow shift         █████░░░░░░░░░░░░░░░  0.23
write ratio       ███░░░░░░░░░░░░░░░░░  0.14
error rate        ░░░░░░░░░░░░░░░░░░░░  0.00
                                       ──────
                  composite z-score    3.67  ← above 3.0 threshold
```

---

## alice's behavioral fingerprint (built from training data)

what the system learned about a normal user during the 14-day training window:

```
hour-of-day activity (utc):

00 ░░░░░░░░░░░░░░░░░░░░
01 ░░░░░░░░░░░░░░░░░░░░
02 ░░░░░░░░░░░░░░░░░░░░
03 ░░░░░░░░░░░░░░░░░░░░     ← attack landed here
04 ░░░░░░░░░░░░░░░░░░░░
05 ░░░░░░░░░░░░░░░░░░░░
06 ░░░░░░░░░░░░░░░░░░░░
07 ░░░░░░░░░░░░░░░░░░░░
08 ██████████████████░░  91 events
09 ████████████████░░░░  83
10 █████████████████░░░  87
11 ██████████████░░░░░░  71
12 ██████████████████░░  92
13 ██████████████████░░  93
14 ██████████████████░░  90
15 █████████████████░░░  86
16 ████████████████░░░░  84
17 ██████████████████░░  91
18 ░░░░░░░░░░░░░░░░░░░░
19 ░░░░░░░░░░░░░░░░░░░░
20 ░░░░░░░░░░░░░░░░░░░░
21 ░░░░░░░░░░░░░░░░░░░░
22 ░░░░░░░░░░░░░░░░░░░░
23 ░░░░░░░░░░░░░░░░░░░░

learned ips:        ['54.231.10.42', '54.231.10.43']
learned uas:        ['aws-cli']
learned regions:
