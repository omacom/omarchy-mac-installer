#!/usr/bin/env python3
"""Reconcile live pkgs.omarchy.org rc/stable releases against live Mac catalogs.

Runs on a schedule (`.github/workflows/mac-release-reconcile.yml`) to detect
when `pkgs.omarchy.org/{rc,stable}/aarch64/omarchy.db` has moved ahead of the
signed `catalog-{rc,stable}.signed.json`, automatically retry transient
pipeline failures, recover from dropped `repository_dispatch` events, and
open/close a `release-blocked` issue if automatic retries are exhausted.

Also provides `verify-catalog-current` so `mac-catalog-sign.yml` refuses to
auto-sign a stale `rc` or `stable` catalog after the channel has already moved
to a newer version.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import catalog_release  # noqa: E402
import release_dispatch  # noqa: E402

CHANNELS = ("rc", "stable")
ACTIVE_STATUSES = frozenset({"queued", "in_progress", "waiting", "pending", "requested"})
DEFAULT_MAX_ATTEMPTS = 3
ALERT_LABEL = "release-blocked"


@dataclass(frozen=True)
class LiveRelease:
    channel: str
    release_tag: str
    final_tag_on_rc: bool
    omarchy_version: str
    omarchy_settings_version: str
    image_prefix: str
    expected_run_title: str


def expected_run_title(release_tag: str, final_tag_on_rc: bool) -> str:
    suffix = " on rc" if final_tag_on_rc else ""
    return f"Mac release pipeline ({release_tag}{suffix})"


def image_prefix_for(channel: str, release_tag: str, final_tag_on_rc: bool) -> str:
    version = release_tag.removeprefix("v")
    if channel == "rc" and final_tag_on_rc:
        return f"omarchy-mac-{version}-rc-r"
    return f"omarchy-mac-{version}-r"


def live_channel_release(channel: str, db_path: Path) -> LiveRelease | None:
    """Return the current release pair in CHANNEL's omarchy.db, or None if
    omarchy and omarchy-settings do not form a matching release pair."""
    if channel not in CHANNELS:
        raise ValueError(f"unsupported channel: {channel}")
    _, entries = release_dispatch.read_database_safe(db_path)
    omarchy = entries.get("omarchy")
    settings = entries.get("omarchy-settings")
    if omarchy is None or settings is None:
        return None
    omarchy_ver = omarchy["VERSION"][0]
    settings_ver = settings["VERSION"][0]
    omarchy_pkgver = release_dispatch.pkgver_of(omarchy_ver)
    settings_pkgver = release_dispatch.pkgver_of(settings_ver)
    if omarchy_pkgver != settings_pkgver:
        return None

    num = r"(0|[1-9][0-9]{0,3})"
    rc_match = re.fullmatch(rf"{num}\.{num}\.{num}rc([1-9][0-9]{{0,3}})", omarchy_pkgver)
    final_match = re.fullmatch(rf"{num}\.{num}\.{num}", omarchy_pkgver)
    if rc_match is not None:
        if channel != "rc":
            return None
        release_tag = f"v{rc_match.group(1)}.{rc_match.group(2)}.{rc_match.group(3)}-rc{rc_match.group(4)}"
        final_tag_on_rc = False
    elif final_match is not None:
        release_tag = f"v{omarchy_pkgver}"
        final_tag_on_rc = channel == "rc"
    else:
        return None

    return LiveRelease(
        channel=channel,
        release_tag=release_tag,
        final_tag_on_rc=final_tag_on_rc,
        omarchy_version=omarchy_ver,
        omarchy_settings_version=settings_ver,
        image_prefix=image_prefix_for(channel, release_tag, final_tag_on_rc),
        expected_run_title=expected_run_title(release_tag, final_tag_on_rc),
    )


def verify_catalog_matches_live(channel: str, catalog_path: Path, db_path: Path) -> str:
    """Refuse if CATALOG_PATH's evidenceRevision does not match the live
    omarchy + omarchy-settings release pair in DB_PATH."""
    live = live_channel_release(channel, db_path)
    if live is None:
        raise catalog_release.Refusal(
            f"live {channel}/aarch64/omarchy.db does not currently serve a matching omarchy + omarchy-settings release pair"
        )
    catalog = catalog_release.load_json(catalog_path, "catalog")
    if not isinstance(catalog, dict) or not catalog.get("models"):
        raise catalog_release.Refusal("catalog has no models")
    revisions = {model.get("evidenceRevision") for model in catalog["models"]}
    if len(revisions) != 1:
        raise catalog_release.Refusal(f"catalog pins multiple evidence revisions: {sorted(map(str, revisions))}")
    revision = next(iter(revisions))
    if not isinstance(revision, str) or not revision.startswith(live.image_prefix):
        raise catalog_release.Refusal(
            f"catalog evidenceRevision {revision!r} does not match live {channel} release "
            f"{live.release_tag} (expected prefix {live.image_prefix!r})"
        )
    return f"channel_current={channel} {live.release_tag} ({revision})"


def catalog_evidence_revision(channel: str, host_spec: str, trust_root: Path) -> str | None:
    """The evidenceRevision served by the live signed catalog for CHANNEL, or None."""
    host = catalog_release.catalog_host(host_spec)
    data = host.fetch(channel)
    if data is None:
        return None
    document = catalog_release.verify_envelope(data, catalog_release.read_trust_root(trust_root))
    revisions = {model.get("evidenceRevision") for model in document.get("models", [])}
    if len(revisions) != 1:
        return None
    revision = next(iter(revisions))
    return revision if isinstance(revision, str) else None


def decide_action(
    live: LiveRelease,
    live_catalog_revision: str | None,
    pipeline_runs: list[dict],
    *,
    dispatch_active: bool = False,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
) -> dict:
    """Pure reconciliation policy for one channel.

    `pipeline_runs` is ordered newest-first (as GitHub Actions API returns it)
    and contains runs of `mac-release-pipeline.yml` on `main`.
    """
    if live_catalog_revision is not None and live_catalog_revision.startswith(live.image_prefix):
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "up-to-date",
            "live_catalog_revision": live_catalog_revision,
            "reason": f"catalog-{live.channel} already serves {live_catalog_revision}",
        }

    matching = [
        run for run in pipeline_runs
        if run.get("head_branch") == "main" and run.get("display_title") == live.expected_run_title
    ]

    for run in matching:
        if run.get("status") in ACTIVE_STATUSES:
            return {
                "channel": live.channel,
                "release_tag": live.release_tag,
                "final_tag_on_rc": live.final_tag_on_rc,
                "action": "wait",
                "run_id": run.get("id"),
                "run_url": run.get("html_url"),
                "reason": f"pipeline run {run.get('id')} is {run.get('status')}",
            }

    if dispatch_active:
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "wait",
            "reason": "release-dispatch.yml is currently running",
        }

    if not matching:
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "dispatch",
            "reason": f"no pipeline run exists for {live.expected_run_title!r}; dispatching",
        }

    latest = matching[0]
    total_attempts = sum(int(run.get("run_attempt") or 1) for run in matching)
    latest_conclusion = latest.get("conclusion")
    latest_id = latest.get("id")
    latest_url = latest.get("html_url")

    if latest_conclusion == "success":
        # A matching run succeeded, yet live catalog still doesn't serve this release
        # (e.g., manual rollback or stale host state): surface an alert instead of looping.
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "alert",
            "run_id": latest_id,
            "run_url": latest_url,
            "reason": (
                f"pipeline run {latest_id} succeeded, but catalog-{live.channel} still serves "
                f"{live_catalog_revision or 'nothing'} instead of {live.release_tag}"
            ),
        }

    if total_attempts >= max_attempts:
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "alert",
            "run_id": latest_id,
            "run_url": latest_url,
            "reason": (
                f"exhausted {total_attempts} pipeline attempts for {live.expected_run_title!r} "
                f"(latest run {latest_id}: {latest_conclusion})"
            ),
        }

    if latest_conclusion in ("failure", "timed_out") and latest_id is not None:
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "rerun-failed",
            "run_id": latest_id,
            "run_url": latest_url,
            "reason": f"re-running failed jobs on run {latest_id} (attempt {total_attempts + 1}/{max_attempts})",
        }

    return {
        "channel": live.channel,
        "release_tag": live.release_tag,
        "final_tag_on_rc": live.final_tag_on_rc,
        "action": "dispatch",
        "reason": f"latest run {latest_id} ended with {latest_conclusion}; dispatching fresh run "
                  f"(attempt {total_attempts + 1}/{max_attempts})",
    }


def download_channel_db(channel: str, target: Path) -> None:
    url = f"https://pkgs.omarchy.org/{channel}/aarch64/omarchy.db?{int(time.time())}"
    last_error: Exception | None = None
    for attempt in range(4):
        try:
            with catalog_release.open_url(url, timeout=60, headers={"Cache-Control": "no-cache"}) as response:
                data = response.read(release_dispatch.MAX_COMPRESSED_DB_BYTES + 1)
            if len(data) > release_dispatch.MAX_COMPRESSED_DB_BYTES:
                raise catalog_release.Refusal(f"{url} exceeds {release_dispatch.MAX_COMPRESSED_DB_BYTES} bytes")
            target.write_bytes(data)
            return
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as error:
            last_error = error
            if attempt < 3:
                time.sleep(2 * (attempt + 1))
    raise catalog_release.Refusal(f"could not fetch {url}: {last_error}")


def gh_json(*args: str) -> object:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])} failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def gh_run(*args: str) -> str:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def alert_issue_title(channel: str) -> str:
    return f"Release blocked: Mac {channel} catalog behind pkgs.omarchy.org"


def ensure_label(repo: str) -> None:
    subprocess.run(
        ["gh", "label", "create", ALERT_LABEL, "--repo", repo, "--color", "B60205",
         "--description", "Automated Mac release reconciliation exhausted retries", "--force"],
        capture_output=True, text=True,
    )


def find_open_alert(repo: str, channel: str) -> dict | None:
    issues = gh_json(
        "issue", "list", "--repo", repo, "--state", "open",
        "--label", ALERT_LABEL, "--json", "number,title,url",
    )
    wanted = alert_issue_title(channel)
    for issue in issues:
        if issue.get("title") == wanted:
            return issue
    return None


def open_or_update_alert(repo: str, decision: dict) -> None:
    channel = decision["channel"]
    title = alert_issue_title(channel)
    body = (
        f"Automated reconciliation could not bring `catalog-{channel}.signed.json` up to "
        f"`{decision['release_tag']}`.\n\n"
        f"- **Channel:** `{channel}`\n"
        f"- **Live packages release:** `{decision['release_tag']}` (`final_tag_on_rc={decision['final_tag_on_rc']}`)\n"
        f"- **Reason:** {decision['reason']}\n"
        f"- **Latest run:** {decision.get('run_url') or 'none'}\n"
    )
    ensure_label(repo)
    existing = find_open_alert(repo, channel)
    if existing is not None:
        gh_run("issue", "comment", str(existing["number"]), "--repo", repo, "--body", body)
    else:
        gh_run("issue", "create", "--repo", repo, "--label", ALERT_LABEL, "--title", title, "--body", body)


def close_resolved_alert(repo: str, decision: dict) -> None:
    existing = find_open_alert(repo, decision["channel"])
    if existing is None:
        return
    comment = (
        f"Resolved automatically: `catalog-{decision['channel']}.signed.json` now serves "
        f"`{decision['live_catalog_revision']}` for `{decision['release_tag']}`."
    )
    gh_run("issue", "close", str(existing["number"]), "--repo", repo, "--comment", comment)


def execute_reconcile(repo: str, host_spec: str, trust_root: Path, *, dry_run: bool, max_attempts: int) -> list[dict]:
    runs_resp = gh_json(
        "api", f"repos/{repo}/actions/workflows/mac-release-pipeline.yml/runs?branch=main&per_page=30"
    )
    pipeline_runs = runs_resp.get("workflow_runs", [])
    dispatch_resp = gh_json(
        "api", f"repos/{repo}/actions/workflows/release-dispatch.yml/runs?per_page=10"
    )
    dispatch_active = any(
        run.get("status") in ACTIVE_STATUSES for run in dispatch_resp.get("workflow_runs", [])
    )

    decisions: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="omarchy-reconcile-") as tmp:
        for channel in CHANNELS:
            db_path = Path(tmp) / f"{channel}-omarchy.db"
            download_channel_db(channel, db_path)
            live = live_channel_release(channel, db_path)
            if live is None:
                decisions.append({
                    "channel": channel,
                    "action": "skip",
                    "reason": f"live {channel}/aarch64/omarchy.db has no matching release pair",
                })
                continue
            live_rev = catalog_evidence_revision(channel, host_spec, trust_root)
            decision = decide_action(
                live,
                live_rev,
                pipeline_runs,
                dispatch_active=dispatch_active,
                max_attempts=max_attempts,
            )
            decisions.append(decision)
            if dry_run:
                continue
            action = decision["action"]
            if action == "up-to-date":
                close_resolved_alert(repo, decision)
            elif action == "rerun-failed":
                gh_run("run", "rerun", str(decision["run_id"]), "--failed", "--repo", repo)
            elif action == "dispatch":
                args = [
                    "workflow", "run", "mac-release-pipeline.yml",
                    "--repo", repo, "--ref", "main",
                    "-f", "dry-run=false",
                    "-f", f"release-tag={decision['release_tag']}",
                ]
                if decision["final_tag_on_rc"]:
                    args += ["-f", "final-tag-on-rc=true"]
                gh_run(*args)
            elif action == "alert":
                open_or_update_alert(repo, decision)
    return decisions


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify-catalog-current")
    verify.add_argument("--channel", required=True, choices=CHANNELS)
    verify.add_argument("--catalog", type=Path, required=True)
    verify.add_argument("--db", type=Path, default=None, help="Local omarchy.db (tests); fetches live if omitted")

    rec = sub.add_parser("reconcile")
    rec.add_argument("--repo", default="omacom/omarchy-mac-installer")
    rec.add_argument("--host", default="github-release")
    rec.add_argument("--trust-root", type=Path, default=catalog_release.DEFAULT_TRUST_ROOT)
    rec.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS)
    rec.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "verify-catalog-current":
            if args.db is not None:
                print(verify_catalog_matches_live(args.channel, args.catalog, args.db))
            else:
                with tempfile.TemporaryDirectory(prefix="omarchy-verify-current-") as tmp:
                    db_path = Path(tmp) / f"{args.channel}-omarchy.db"
                    download_channel_db(args.channel, db_path)
                    print(verify_catalog_matches_live(args.channel, args.catalog, db_path))
        elif args.command == "reconcile":
            decisions = execute_reconcile(
                args.repo, args.host, args.trust_root, dry_run=args.dry_run, max_attempts=args.max_attempts
            )
            print(json.dumps(decisions, indent=2))
    except (catalog_release.Refusal, release_dispatch.Refusal, RuntimeError) as error:
        print(f"reconcile_releases: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
