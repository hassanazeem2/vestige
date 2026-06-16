"""
detector.

this is the core of vestige. takes a session (group of events from one
principal in a short time window) and compares it against that principals
baseline. returns a drift score per feature plus a composite z-score.

drift scoring methods used:
  - kl divergence for distributions (hour, dow)
  - set membership ratio for ips and user agents
  - cosine distance for service usage vectors
  - markov transition probability for api ngram sequences
  - simple ratio comparison for error rate and write ratio
"""

import math
import numpy as np
from collections import defaultdict

from .features import FeatureExtractor


# weights for combining the different drift scores into one composite score.
# tuned by hand from playing with sample data - the ngram and ip features are
# the strongest signals so they get the highest weight
DEFAULT_WEIGHTS = {
    "hour": 0.15,
    "dow": 0.08,
    "ip": 0.22,
    "region": 0.10,
    "user_agent": 0.10,
    "service": 0.12,
    "ngram": 0.18,
    "error_rate": 0.03,
    "write_ratio": 0.02,
}


class Detector:
    """compares a session against a baseline to detect behavioral drift"""

    def __init__(self, baseline_store, weights=None, threshold=3.0):
        self.store = baseline_store
        self.weights = weights or DEFAULT_WEIGHTS
        # threshold is in z-score units. 3.0 means roughly 99.7th percentile
        self.threshold = threshold
        self.extractor = FeatureExtractor()

    def score_session(self, principal, session_events):
        """
        main scoring function. takes the principal name and the events in
        a session, returns a dict with per-feature drift scores plus the
        composite z-score and whether its an anomaly.
        """
        baseline = self.store.get(principal)

        # if we have no baseline for this principal we cant score them.
        # this is technically a signal too (new unknown identity) but we
        # handle that separately - here we just bail
        if baseline is None:
            return {
                "principal": principal,
                "no_baseline": True,
                "is_anomaly": False,
                "composite_score": 0.0,
                "scores": {},
            }

        session_fp = self.extractor.extract(session_events)

        scores = {
            "hour": self._kl_divergence(baseline["hour_dist"], session_fp["hour_dist"]),
            "dow": self._kl_divergence(baseline["dow_dist"], session_fp["dow_dist"]),
            "ip": self._ip_novelty(baseline["source_ips"], session_fp["source_ips"]),
            "region": self._dist_drift(baseline["regions"], session_fp["regions"]),
            "user_agent": self._set_novelty(baseline["user_agents"], session_fp["user_agents"]),
            "service": self._cosine_drift(baseline["service_dist"], session_fp["service_dist"]),
            "ngram": self._ngram_surprise(baseline["ngrams"], session_fp["ngrams"]),
            "error_rate": abs(session_fp["error_rate"] - baseline["error_rate"]),
            "write_ratio": abs(session_fp["write_ratio"] - baseline["write_ratio"]),
        }

        # composite score = weighted sum of all the feature scores. then we
        # convert to a z-score so the threshold is interpretable
        composite = sum(scores[k] * self.weights[k] for k in scores)

        # normalize to z-score using a reference scale. tuned from sample data
        # so a textbook compromise (new ip + new ua + odd hour + novel api seq)
        # lands above the default threshold of 3.0. for production youd want
        # to calibrate this against your own historical sessions
        z_score = composite / 0.35

        return {
            "principal": principal,
            "no_baseline": False,
            "is_anomaly": z_score > self.threshold,
            "composite_score": composite,
            "z_score": z_score,
            "scores": scores,
            "session_event_count": len(session_events),
            "session_start": session_events[0]["timestamp"].isoformat() if session_events else None,
            "session_end": session_events[-1]["timestamp"].isoformat() if session_events else None,
            "triggering_factors": self._explain(scores, baseline, session_fp),
        }

    def _kl_divergence(self, p, q):
        # kl divergence measures how different two probability distributions are.
        # we add tiny epsilon to avoid log(0) blowing up
        eps = 1e-10
        p = np.asarray(p) + eps
        q = np.asarray(q) + eps
        p = p / p.sum()
        q = q / q.sum()
        # symmetric kl (jensen shannon would be cleaner but this works fine)
        return float(np.sum(q * np.log(q / p)))

    def _ip_novelty(self, baseline_ips, session_ips):
        # what fraction of session ips are brand new (never seen in baseline)
        if not session_ips:
            return 0.0
        novel = session_ips - baseline_ips
        return len(novel) / len(session_ips)

    def _set_novelty(self, baseline_set, session_set):
        # same as ip novelty but for any set. used for user agents
        if not session_set:
            return 0.0
        novel = session_set - baseline_set
        return len(novel) / len(session_set)

    def _dist_drift(self, baseline_dict, session_dict):
        # drift between two sparse distributions stored as dicts.
        # we align the keys, then compute total variation distance
        if not session_dict:
            return 0.0
        keys = set(baseline_dict.keys()) | set(session_dict.keys())
        if not keys:
            return 0.0
        total = 0.0
        for k in keys:
            total += abs(baseline_dict.get(k, 0.0) - session_dict.get(k, 0.0))
        return total / 2

    def _cosine_drift(self, baseline_dict, session_dict):
        # 1 - cosine similarity. compares the service usage vectors.
        # if the user normally hits 80% ec2 / 20% s3 and now theyre 100% iam
        # that gives a high score here
        keys = list(set(baseline_dict.keys()) | set(session_dict.keys()))
        if not keys:
            return 0.0

        b = np.array([baseline_dict.get(k, 0.0) for k in keys])
        s = np.array([session_dict.get(k, 0.0) for k in keys])

        if np.linalg.norm(b) == 0 or np.linalg.norm(s) == 0:
            return 1.0

        cos_sim = np.dot(b, s) / (np.linalg.norm(b) * np.linalg.norm(s))
        return float(1.0 - cos_sim)

    def _ngram_surprise(self, baseline_ngrams, session_ngrams):
        # this is the markov-style scoring. for each ngram in the session,
        # how unexpected was it given the baseline transitions? we average
        # the surprise across all ngrams in the session
        if not session_ngrams:
            return 0.0

        # build a transition prob lookup from the baseline. for each first
        # element of an ngram, what are the probabilities of what comes next
        transitions = defaultdict(lambda: defaultdict(float))
        for gram, count in baseline_ngrams.items():
            if len(gram) >= 2:
                prefix = gram[:-1]
                last = gram[-1]
                transitions[prefix][last] += count

        # normalize each prefix to a probability dist
        for prefix in transitions:
            total = sum(transitions[prefix].values())
            for k in transitions[prefix]:
                transitions[prefix][k] /= total

        # now score each session ngram
        total_surprise = 0.0
        count = 0
        for gram, occurrences in session_ngrams.items():
            if len(gram) < 2:
                continue
            prefix = gram[:-1]
            last = gram[-1]

            # if the prefix is totally new, max surprise.
            # otherwise surprise = -log(prob of this transition)
            if prefix not in transitions:
                surprise = 5.0  # capped to keep things sane
            else:
                prob = transitions[prefix].get(last, 0.0)
                if prob == 0:
                    surprise = 5.0
                else:
                    surprise = -math.log(prob)
                    surprise = min(surprise, 5.0)

            total_surprise += surprise * occurrences
            count += occurrences

        if count == 0:
            return 0.0
        return total_surprise / count / 5.0  # normalize to 0-1ish

    def _explain(self, scores, baseline, session_fp):
        # human readable explanation of what triggered the score. used in
        # the dashboard and the alert payload so a soc analyst can quickly
        # see WHY something was flagged
        reasons = []

        if scores["ip"] > 0.5:
            novel_ips = session_fp["source_ips"] - baseline["source_ips"]
            reasons.append(f"new source ip(s): {', '.join(list(novel_ips)[:3])}")

        if scores["user_agent"] > 0.5:
            novel_uas = session_fp["user_agents"] - baseline["user_agents"]
            reasons.append(f"new user agent(s): {', '.join(list(novel_uas)[:3])}")

        if scores["hour"] > 0.5:
            session_peak = int(np.argmax(session_fp["hour_dist"]))
            baseline_peak = int(np.argmax(baseline["hour_dist"]))
            reasons.append(
                f"unusual time of day (active at hr {session_peak}, normally hr {baseline_peak})"
            )

        if scores["ngram"] > 0.4:
            reasons.append("api call sequence differs from learned patterns")

        if scores["service"] > 0.4:
            reasons.append("service usage mix differs from baseline")

        if scores["region"] > 0.3:
            new_regions = set(session_fp["regions"].keys()) - set(baseline["regions"].keys())
            if new_regions:
                reasons.append(f"activity in new region(s): {', '.join(list(new_regions)[:3])}")

        return reasons

    def scan_events(self, events, session_gap_seconds=900):
        """
        run detection across a whole batch of events. groups events by principal,
        breaks each principals events into sessions, scores each session.
        returns the list of all session scores sorted by anomaly first.
        """
        from .features import session_window
        from .ingest import group_by_principal

        groups = group_by_principal(events)
        all_results = []

        for principal, principal_events in groups.items():
            sessions = session_window(principal_events, max_gap_seconds=session_gap_seconds)
            for session in sessions:
                if len(session) < 3:
                    # super short sessions arent worth scoring - too little
                    # signal and they create noise in the results
                    continue
                result = self.score_session(principal, session)
                all_results.append(result)

        # sort by z score descending so the worst stuff is at the top
        all_results.sort(key=lambda r: r.get("z_score", 0), reverse=True)
        return all_results
