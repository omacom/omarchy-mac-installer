#!/usr/bin/env python3
"""Compare recorded Stage 1 timings for one cold download and one warm cache run."""

import argparse
from collections import defaultdict
from dataclasses import dataclass, replace
import json
import math
from pathlib import Path
import re

APP = ("app_handoff", "credential_validation", "helper_import")
ENGINE = ("preflight", "remove_existing_install", "prepare_target",
          "install_stub_and_esp", "prepare_recovery_handoff")
MESSAGE = re.compile(r"\bphase=(\w+) seconds=(\S+) completed=(\S+)\s*$")


@dataclass(frozen=True)
class Sample:
    seconds: float
    completed: bool
    comparable: bool = True

    def __post_init__(self):
        if type(self.seconds) not in (int, float) or not math.isfinite(self.seconds) or self.seconds < 0:
            raise ValueError("invalid duration")

    def __str__(self):
        return f"{self.seconds:.3f}" + ("" if self.completed else "!")


def read_log(path, rows):
    """Read InstallerPerformance.measure messages from a filtered compact log export."""
    found = False
    with path.open("rb") as source:
        for line, raw in enumerate(source, 1):
            try:
                match = MESSAGE.search(raw.decode())
                if not match or match[1] not in APP:
                    continue
                completed = {"true": True, "false": False, "1": True, "0": False}[match[3]]
                rows[match[1]].append(Sample(float(match[2]), completed))
                found = True
            except (ValueError, KeyError) as error:
                raise ValueError(f"{path} line {line} has an invalid performance message") from error
    if not found:
        raise ValueError(f"{path} contains no app or helper timings")


def read_run(path, log):
    rows = defaultdict(list)
    images = defaultdict(list)
    with path.open("rb") as source:
        for line, raw in enumerate(source, 1):
            try:
                record = json.loads(raw.decode())
                phase, outcome = record["phase"], record["outcome"]
                if not isinstance(phase, str) or outcome not in ("completed", "failed"):
                    raise ValueError
                sample = Sample(record["seconds"], outcome == "completed")
                if phase in ENGINE:
                    rows[phase].append(sample)
                elif phase in ("image_write", "image_flush", "image_readback"):
                    size = record["bytes"]
                    if type(size) is not int or size < 0 or (sample.completed and size == 0):
                        raise ValueError
                    if phase == "image_readback":
                        # A partition name is local to one run. Do not infer a role from its number.
                        rows[f"readback ({size} B)"].append(sample)
                    else:
                        image = record["image"]
                        if image not in ("boot.img", "root.img"):
                            raise ValueError
                        images[f"{image} ({size} B)"].append((line, phase, sample))
            except (ValueError, KeyError, TypeError, OverflowError, RecursionError) as error:
                raise ValueError(f"{path} line {line} has an invalid timing record") from error

    for label, events in images.items():
        # NativeRawPartitionWriter records write then flush separately. In omarchy_image.py
        # the flush timer is inside the write timer, so its record arrives first.
        writes = [sample for _, phase, sample in events if phase == "image_write"]
        flushes = [sample for _, phase, sample in events if phase == "image_flush"]
        if len(writes) == len(flushes) == 1 and events[1][0] == events[0][0] + 1:
            seconds = writes[0].seconds
            if events[0][1] == "image_write":
                seconds += flushes[0].seconds
            rows[label + " write + flush"].append(Sample(seconds, writes[0].completed and flushes[0].completed))
        elif writes:
            rows[label + " unpaired write"] = [replace(sample, comparable=False) for sample in writes]
        if flushes:
            rows[label + " flush"] = flushes

    if not rows:
        raise ValueError(f"{path} contains no Stage 1 timings")
    if log:
        read_log(log, rows)
    return rows


def report(cold, warm):
    table = [("Stage 1 phase (seconds)", "cold", "warm", "warm - cold")]
    labels = cold.keys() | warm.keys()
    for label in (*APP, *ENGINE, *sorted(labels.difference(APP, ENGINE))):
        left, right = cold.get(label, []), warm.get(label, [])
        if not left and not right:
            continue
        delta = "-"
        if len(left) == len(right) == 1 and all(s.completed and s.comparable for s in (*left, *right)):
            delta = f"{right[0].seconds - left[0].seconds:+.3f}"
        table.append((label, ",".join(map(str, left)) or "-", ",".join(map(str, right)) or "-", delta))
    widths = [max(map(len, column)) for column in zip(*table)]
    for label, *values in table:
        print(label.ljust(widths[0]), *(value.rjust(width) for value, width in zip(values, widths[1:])), sep="  ")
    print("! failed   - unavailable   , repeated samples")
    print("Timings overlap. Do not add the rows or treat them as elapsed install time.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for run in ("cold", "warm"):
        parser.add_argument(f"--{run}", type=Path, required=True, help="copy of the .performance.jsonl sidecar")
        parser.add_argument(f"--{run}-log", type=Path, help="optional filtered compact performance log")
    args = parser.parse_args()
    try:
        if args.cold.samefile(args.warm):
            raise ValueError("choose separate cold and warm sidecars")
        if args.cold_log and args.warm_log and args.cold_log.samefile(args.warm_log):
            raise ValueError("choose separate cold and warm log exports")
        report(read_run(args.cold, args.cold_log), read_run(args.warm, args.warm_log))
    except (OSError, ValueError, OverflowError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
