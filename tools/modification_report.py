#!/usr/bin/env python3
"""Summarize ordered mechanisms from the pinned corpus, never success rates.

Signatures are deduplicated per source, so copied BAT profiles do not vote twice.
Payload filenames are parameters, not evidence of equal bytes or successful use.
"""
import argparse
import collections
import json
from pathlib import Path


def report(corpus):
    seen = set()
    sources = {}
    for profile in corpus["profiles"]:
        repository = profile["repository"]
        key = (repository, profile["signature"])
        if key in seen:
            continue
        seen.add(key)
        source = sources.setdefault(repository, {
            "unique_recipes": 0, "ordered_mechanisms": collections.Counter(),
            "fooling": collections.Counter(), "parameters": {},
        })
        source["unique_recipes"] += 1
        source["ordered_mechanisms"][",".join(profile["modes"])] += 1
        for name, values in profile["features"].items():
            if name == "dpi-desync-fooling":
                # Duplicate options retain their order in the raw corpus;
                # the last scalar assignment is the effective one.
                source["fooling"][values[-1]] += 1
            elif any(axis in name for axis in (
                "split-pos", "seqovl", "repeats", "ttl", "cutoff",
                "fake-tls-mod", "udplen", "ipfrag", "syndata")):
                counter = source["parameters"].setdefault(name, collections.Counter())
                counter[values[-1]] += 1
    for source in sources.values():
        for name in ("ordered_mechanisms", "fooling"):
            source[name] = dict(sorted(source[name].items()))
        source["parameters"] = {
            name: dict(sorted(counter.items()))
            for name, counter in sorted(source["parameters"].items())
        }
    return {"schema": 1,
            "meaning": "pinned recipe prevalence, not success probability or causal evidence",
            "sources": corpus["sources"], "summary": sources}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.output.write_text(json.dumps(report(json.loads(args.corpus.read_text())),
                                      ensure_ascii=False, indent=2) + "\n")
