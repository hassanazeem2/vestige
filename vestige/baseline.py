"""
baseline storage.

builds and persists behavioral baselines per principal. baselines get saved as
pickles to data/ since the fingerprints have numpy arrays and sets that dont
serialize cleanly to json.

a baseline is just a fingerprint built from a "training window" of events that
we trust as normal behavior.
"""

import pickle
from pathlib import Path
from datetime import timedelta

from .features import FeatureExtractor
from .ingest import group_by_principal, filter_by_time


class BaselineStore:
    """builds, saves, and loads behavioral baselines per principal"""

    def __init__(self, store_path="data/baselines.pkl"):
        self.store_path = Path(store_path)
        self.baselines = {}  # principal -> fingerprint
        self.metadata = {}   # principal -> info about when this was built etc

    def build(self, events, window_days=14):
        """
        build baselines from the FIRST window_days of activity in the event log.
        the assumption is that the training window is "clean" - if youve already
        been compromised during training, the baseline learns the attacker as
        normal which obv defeats the purpose.
        """
        if not events:
            return

        # figure out the training window
        start_time = events[0]["timestamp"]
        end_time = start_time + timedelta(days=window_days)

        training_events = filter_by_time(events, start=start_time, end=end_time)
        groups = group_by_principal(training_events)

        extractor = FeatureExtractor()

        for principal, principal_events in groups.items():
            # skip principals with too little data - the baseline would be
            # unreliable and trigger false positives on everything
            if len(principal_events) < 10:
                continue

            fingerprint = extractor.extract(principal_events)
            self.baselines[principal] = fingerprint
            self.metadata[principal] = {
                "training_event_count": len(principal_events),
                "training_start": start_time.isoformat(),
                "training_end": end_time.isoformat(),
            }

        return self.baselines

    def get(self, principal):
        # return the baseline for a principal, or None if we dont have one yet
        return self.baselines.get(principal)

    def all_principals(self):
        return list(self.baselines.keys())

    def save(self):
        # write everything to disk so we dont have to rebuild every run
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.store_path, "wb") as f:
            pickle.dump(
                {"baselines": self.baselines, "metadata": self.metadata},
                f,
            )

    def load(self):
        # load from disk if the file exists
        if not self.store_path.exists():
            return False

        with open(self.store_path, "rb") as f:
            data = pickle.load(f)

        self.baselines = data.get("baselines", {})
        self.metadata = data.get("metadata", {})
        return True

    def summary(self):
        # quick summary for the dashboard / cli output
        return {
            "principal_count": len(self.baselines),
            "principals": [
                {
                    "name": p,
                    "training_events": self.metadata.get(p, {}).get("training_event_count", 0),
                    "ip_count": len(self.baselines[p]["source_ips"]),
                    "region_count": len(self.baselines[p]["regions"]),
                    "service_count": len(self.baselines[p]["service_dist"]),
                }
                for p in self.baselines
            ],
        }
