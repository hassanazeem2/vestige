"""
feature extraction.

turns a list of cloudtrail events for one principal into a behavioral
fingerprint - basically a bunch of distributions and sets that describe
how that identity normally behaves.

the fingerprint covers:
  - when they work (hour of day, day of week)
  - where they call from (ips, regions)
  - what tools they use (user agents)
  - what services they touch and how often
  - what api call sequences they run (markov style)
  - timing between calls
"""

from collections import Counter, defaultdict
import numpy as np


class FeatureExtractor:
    """builds a behavioral fingerprint dict from a list of normalized events"""

    def __init__(self, ngram_size=2):
        # ngram size for api call sequences. 2 means we track pairs like
        # (DescribeInstances, RunInstances). 3 catches longer patterns but
        # needs way more data to be reliable
        self.ngram_size = ngram_size

    def extract(self, events):
        # main entry point - takes events for ONE principal and returns a
        # fingerprint dict
        if not events:
            return self._empty_fingerprint()

        return {
            "event_count": len(events),
            "hour_dist": self._hour_distribution(events),
            "dow_dist": self._dow_distribution(events),
            "source_ips": self._source_ip_set(events),
            "regions": self._region_distribution(events),
            "user_agents": self._user_agent_set(events),
            "service_dist": self._service_distribution(events),
            "ngrams": self._api_ngrams(events),
            "inter_call_seconds": self._inter_call_timing(events),
            "error_rate": self._error_rate(events),
            "write_ratio": self._write_ratio(events),
        }

    def _empty_fingerprint(self):
        # need this so detection on a new principal doesnt crash
        return {
            "event_count": 0,
            "hour_dist": np.zeros(24),
            "dow_dist": np.zeros(7),
            "source_ips": set(),
            "regions": {},
            "user_agents": set(),
            "service_dist": {},
            "ngrams": {},
            "inter_call_seconds": [],
            "error_rate": 0.0,
            "write_ratio": 0.0,
        }

    def _hour_distribution(self, events):
        # build a probability distribution over the 24 hours of the day
        # +1 smoothing so we dont get zeros (which break kl divergence later)
        counts = np.ones(24)
        for e in events:
            counts[e["timestamp"].hour] += 1
        return counts / counts.sum()

    def _dow_distribution(self, events):
        # day of week distribution. 0 = monday, 6 = sunday
        counts = np.ones(7)
        for e in events:
            counts[e["timestamp"].weekday()] += 1
        return counts / counts.sum()

    def _source_ip_set(self, events):
        # just the set of source ips. we keep it as a set because the membership
        # check is what matters for detection - new ip = sus
        return {e["source_ip"] for e in events if e["source_ip"]}

    def _region_distribution(self, events):
        # how often each region is used. dict not numpy array because regions
        # are sparse - most users only touch 1-2 regions
        c = Counter(e["region"] for e in events if e["region"])
        total = sum(c.values()) or 1
        return {r: count / total for r, count in c.items()}

    def _user_agent_set(self, events):
        # we normalize user agents a bit - the full string has version numbers
        # that change all the time. we just keep the tool name basically
        agents = set()
        for e in events:
            ua = e.get("user_agent", "")
            if ua:
                # cloudtrail uas look like "aws-cli/2.15.0 Python/3.11..."
                # we just grab the first slash-separated piece
                agents.add(ua.split("/")[0].split()[0])
        return agents

    def _service_distribution(self, events):
        # which aws services they call and how often. event source looks like
        # "ec2.amazonaws.com" so we trim that
        c = Counter()
        for e in events:
            src = e.get("event_source", "")
            if src.endswith(".amazonaws.com"):
                src = src[:-len(".amazonaws.com")]
            c[src] += 1
        total = sum(c.values()) or 1
        return {s: count / total for s, count in c.items()}

    def _api_ngrams(self, events):
        # this is the cool part - we track which api calls follow which.
        # if someone normally goes DescribeInstances -> RunInstances and
        # suddenly they go ListUsers -> CreateAccessKey thats a huge signal
        ngrams = defaultdict(int)
        names = [e["event_name"] for e in events]

        if len(names) < self.ngram_size:
            return {}

        for i in range(len(names) - self.ngram_size + 1):
            gram = tuple(names[i : i + self.ngram_size])
            ngrams[gram] += 1

        return dict(ngrams)

    def _inter_call_timing(self, events):
        # seconds between consecutive api calls. attackers often work in bursts
        # while real users have more spread out timing
        if len(events) < 2:
            return []

        gaps = []
        for i in range(1, len(events)):
            delta = (events[i]["timestamp"] - events[i - 1]["timestamp"]).total_seconds()
            gaps.append(delta)
        return gaps

    def _error_rate(self, events):
        # fraction of calls that errored. credential stuffing or recon often
        # triggers lots of accessdenied errors
        if not events:
            return 0.0
        errors = sum(1 for e in events if e.get("error_code"))
        return errors / len(events)

    def _write_ratio(self, events):
        # ratio of writes vs reads. real users mostly read. attackers doing
        # something with stolen creds tend to do more writes
        if not events:
            return 0.0
        writes = sum(1 for e in events if not e.get("read_only", True))
        return writes / len(events)


def session_window(events, max_gap_seconds=900):
    """
    group events into sessions. a session is a burst of activity with no gap
    longer than max_gap_seconds (default 15 min). detection runs per-session
    not per-event so we can look at behavior holistically.
    """
    if not events:
        return []

    sessions = []
    current = [events[0]]

    for e in events[1:]:
        gap = (e["timestamp"] - current[-1]["timestamp"]).total_seconds()
        if gap > max_gap_seconds:
            sessions.append(current)
            current = [e]
        else:
            current.append(e)

    if current:
        sessions.append(current)

    return sessions
