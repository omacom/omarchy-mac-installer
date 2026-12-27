#!/usr/bin/env python3
"""Reconcile live pkgs.omarchy.org rc/stable release tags against live Mac catalogs.

Runs on a schedule (`.github/workflows/mac-release-reconcile.yml`) to detect
when `pkgs.omarchy.org/{rc,stable}/aarch64/omarchy.db`'s matching `omarchy` +
`omarchy-settings` release pair has moved to a newer release tag than the
signed `catalog-{rc,stable}.signed.json`, automatically retry transient
pipeline failures, recover from dropped `repository_dispatch` events, refuse
automatic downgrades or unrecognized published revisions, and open/close a
`release-blocked` issue (without comment spam) if automatic retries are
exhausted.

Also provides `verify-catalog-current` so `mac-catalog-sign.yml` (in both
`sign` and `publish` for `gate: evidence`) enforces live package-pair agreement
(`omarchy` and `omarchy-settings` share the exact Arch version including epoch)
and release-tag currency (the catalog's `evidenceRevision` strictly belongs to
that channel and matches the live pair's release tag, e.g. `v4.6.3` or
`v4.6.3-rc2`). Same-tag package rebuilds (`pkgrel` bumps or `-r2` respins)
share one release tag and are not distinguished by `evidenceRevision` alone.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime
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
# Strictly below the 14-day artifact retention of mac-image.yml and mac-catalog.yml
# so rerun-failed never targets a run whose required upstream artifacts expired.
MAX_RERUN_AGE_DAYS = 13
MAX_RUN_PAGES = 5
MAX_ISSUE_PAGES = 50
DISPATCH_SETTLE_SECONDS = 120
BOT_LOGIN = "github-actions[bot]"

# Strict per-channel image revision regexes (never allowing `-rc-r` to match stable's `-r<N>-`).
STABLE_IMAGE_RE = re.compile(
    r"^omarchy-mac-(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-r([1-9][0-9]{0,2})-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}\Z"
)
RC_IMAGE_RE = re.compile(
    r"^omarchy-mac-(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc([1-9][0-9]*)?-r([1-9][0-9]{0,2})-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}\Z"
)

VersionKey = tuple[int, int, int, int, int]  # (major, minor, patch, is_final, rc_num)


@dataclass(frozen=True)
class LiveRelease:
    channel: str
    release_tag: str
    final_tag_on_rc: bool
    omarchy_version: str
    omarchy_settings_version: str
    version_key: VersionKey
    expected_run_title: str


def expected_run_title(release_tag: str, final_tag_on_rc: bool) -> str:
    suffix = " on rc" if final_tag_on_rc else ""
    return f"Mac release pipeline ({release_tag}{suffix})"


def override_run_title(release_tag: str, final_tag_on_rc: bool) -> str:
    suffix = " on rc" if final_tag_on_rc else ""
    return f"Mac release pipeline ({release_tag}{suffix}, override)"


def parse_image_revision(channel: str, revision: str | None) -> VersionKey | None:
    """Parse an rc or stable evidenceRevision into a comparable version tuple
    (major, minor, patch, is_final, rc_num), returning None if it does not
    strictly belong to CHANNEL."""
    if not isinstance(revision, str):
        return None
    if channel == "stable":
        match = STABLE_IMAGE_RE.fullmatch(revision)
        if match is None:
            return None
        return (int(match.group(1)), int(match.group(2)), int(match.group(3)), 1, 0)
    if channel == "rc":
        match = RC_IMAGE_RE.fullmatch(revision)
        if match is None:
            return None
        rc_str = match.group(4)
        if rc_str is None:
            return (int(match.group(1)), int(match.group(2)), int(match.group(3)), 1, 0)
        return (int(match.group(1)), int(match.group(2)), int(match.group(3)), 0, int(rc_str))
    return None


def live_channel_release(channel: str, db_path: Path) -> LiveRelease | None:
    """Return the current release pair in CHANNEL's omarchy.db, or None if
    omarchy and omarchy-settings do not form a matching release pair (including
    exact epoch equality, matching release_dispatch.py)."""
    if channel not in CHANNELS:
        raise ValueError(f"unsupported channel: {channel}")
    _, entries = release_dispatch.read_database_safe(db_path)
    omarchy = entries.get("omarchy")
    settings = entries.get("omarchy-settings")
    if omarchy is None or settings is None:
        return None
    omarchy_ver = omarchy["VERSION"][0]
    settings_ver = settings["VERSION"][0]
    # Preserve epoch when comparing the pair (matching release_dispatch.py / candidate_set.py).
    if (
        release_dispatch.channel_set.candidate_set.package_version(omarchy_ver)
        != release_dispatch.channel_set.candidate_set.package_version(settings_ver)
    ):
        return None

    omarchy_pkgver = release_dispatch.pkgver_of(omarchy_ver)
    num = r"(0|[1-9][0-9]{0,3})"
    rc_match = re.fullmatch(rf"{num}\.{num}\.{num}rc([1-9][0-9]{{0,3}})", omarchy_pkgver)
    final_match = re.fullmatch(rf"{num}\.{num}\.{num}", omarchy_pkgver)
    if rc_match is not None:
        if channel != "rc":
            return None
        major, minor, patch, rc_num = (int(rc_match.group(i)) for i in (1, 2, 3, 4))
        release_tag = f"v{major}.{minor}.{patch}-rc{rc_num}"
        final_tag_on_rc = False
        version_key: VersionKey = (major, minor, patch, 0, rc_num)
    elif final_match is not None:
        major, minor, patch = (int(final_match.group(i)) for i in (1, 2, 3))
        release_tag = f"v{major}.{minor}.{patch}"
        final_tag_on_rc = channel == "rc"
        version_key = (major, minor, patch, 1, 0)
    else:
        return None

    return LiveRelease(
        channel=channel,
        release_tag=release_tag,
        final_tag_on_rc=final_tag_on_rc,
        omarchy_version=omarchy_ver,
        omarchy_settings_version=settings_ver,
        version_key=version_key,
        expected_run_title=expected_run_title(release_tag, final_tag_on_rc),
    )


def _extract_catalog_revision(catalog: object) -> str:
    if not isinstance(catalog, dict) or not catalog.get("models"):
        raise catalog_release.Refusal("catalog has no models")
    revisions = {model.get("evidenceRevision") for model in catalog["models"]}
    if len(revisions) != 1:
        raise catalog_release.Refusal(f"catalog pins multiple evidence revisions: {sorted(map(str, revisions))}")
    revision = next(iter(revisions))
    if not isinstance(revision, str):
        raise catalog_release.Refusal("catalog evidenceRevision is not a string")
    return revision


def verify_catalog_matches_live(
    channel: str,
    *,
    catalog_path: Path | None = None,
    envelope_path: Path | None = None,
    trust_root: Path = catalog_release.DEFAULT_TRUST_ROOT,
    db_path: Path,
    host_spec: str | None = None,
) -> str:
    """Refuse if the unsigned catalog or signed envelope's evidenceRevision
    does not strictly match the live omarchy + omarchy-settings release pair
    for CHANNEL in DB_PATH, or (when HOST_SPEC is given) if it would downgrade
    an already-published newer catalog."""
    if (catalog_path is None) == (envelope_path is None):
        raise catalog_release.Refusal("pass exactly one of --catalog or --envelope")
    live = live_channel_release(channel, db_path)
    if live is None:
        raise catalog_release.Refusal(
            f"live {channel}/aarch64/omarchy.db does not currently serve a matching omarchy + omarchy-settings release pair"
        )
    if envelope_path is not None:
        if not envelope_path.is_file() or envelope_path.is_symlink():
            raise catalog_release.Refusal(f"missing or unsafe envelope: {envelope_path}")
        document = catalog_release.verify_envelope(
            envelope_path.read_bytes(), catalog_release.read_trust_root(trust_root)
        )
        if document.get("channel") != channel:
            raise catalog_release.Refusal(
                f"envelope declares channel {document.get('channel')!r}, not {channel!r}"
            )
    else:
        assert catalog_path is not None
        document = catalog_release.load_json(catalog_path, "catalog")
    revision = _extract_catalog_revision(document)
    parsed = parse_image_revision(channel, revision)
    if parsed is None or parsed != live.version_key:
        raise catalog_release.Refusal(
            f"catalog evidenceRevision {revision!r} does not match live {channel} release {live.release_tag}"
        )
    if host_spec is not None:
        published_rev = catalog_evidence_revision(channel, host_spec, trust_root)
        if published_rev is not None:
            published_key = parse_image_revision(channel, published_rev)
            if published_key is None:
                raise catalog_release.Refusal(
                    f"published catalog-{channel} has unrecognized evidenceRevision {published_rev!r}"
                )
            if parsed < published_key:
                raise catalog_release.Refusal(
                    f"catalog {revision!r} ({live.release_tag}) is older than published "
                    f"catalog-{channel} ({published_rev}); refusing automatic downgrade"
                )
    return f"channel_current={channel} {live.release_tag} ({revision})"


def _parse_catalog_timestamp(value: object, field: str, location: str) -> datetime.datetime:
    if not isinstance(value, str) or not catalog_release.ISO_UTC_TIMESTAMP.fullmatch(value):
        raise catalog_release.Refusal(
            f"live empty catalog at {location} has missing or invalid {field}: {value!r}"
        )
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        raise catalog_release.Refusal(
            f"live empty catalog at {location} has invalid {field}: {value!r}"
        ) from None


def catalog_evidence_revision(channel: str, host_spec: str, trust_root: Path) -> str | None:
    """The evidenceRevision served by the live signed catalog for CHANNEL, or
    None ONLY when no catalog exists yet or the live signed catalog is a valid,
    channel-bound empty catalog (`models: []`, the installer's 'No Mac release
    yet' state). Refuses invalid envelopes, wrong declared channels, malformed
    empty catalogs, malformed client-schema model fields, missing/non-string
    revisions, or multiple distinct revisions so a corrupt existing catalog
    never looks absent or up-to-date."""
    host = catalog_release.catalog_host(host_spec)
    data = host.fetch(channel)
    if data is None:
        return None
    document = catalog_release.verify_envelope(data, catalog_release.read_trust_root(trust_root))
    schema = document.get("schemaVersion")
    declared = document.get("channel")
    if type(schema) is int and schema >= catalog_release.SCHEMA_5:
        if declared != channel:
            raise catalog_release.Refusal(
                f"live catalog at {host.describe(channel)} declares channel {declared!r}, not {channel!r}"
            )
    elif declared not in (None, channel):
        raise catalog_release.Refusal(
            f"live catalog at {host.describe(channel)} declares channel {declared!r}, not {channel!r}"
        )
    model_errs = catalog_release.supported_models.model_errors(document.get("models"))
    if model_errs:
        raise catalog_release.Refusal(
            f"live catalog at {host.describe(channel)} has malformed model entries: {'; '.join(model_errs)}"
        )
    if document["models"] == []:
        location = host.describe(channel)
        if not catalog_release._is_supported_schema(document.get("schemaVersion")):
            raise catalog_release.Refusal(
                f"live empty catalog at {location} has missing or unsupported schemaVersion"
            )
        if not catalog_release._is_uint64_positive(document.get("sequence")):
            raise catalog_release.Refusal(
                f"live empty catalog at {location} has missing or invalid sequence"
            )
        issued_at = _parse_catalog_timestamp(document.get("issuedAt"), "issuedAt", location)
        if "expiresAt" in document and document["expiresAt"] is not None:
            expires_at = _parse_catalog_timestamp(document["expiresAt"], "expiresAt", location)
            if not (issued_at < expires_at):
                raise catalog_release.Refusal(
                    f"live empty catalog at {location} has expiresAt ({document['expiresAt']!r}) "
                    f"not after issuedAt ({document['issuedAt']!r})"
                )
        empty_errs = catalog_release.supported_models.catalog_errors(document, channel)
        if empty_errs:
            raise catalog_release.Refusal(
                f"live empty catalog at {location} is invalid: {'; '.join(empty_errs)}"
            )
        return None
    return _extract_catalog_revision(document)


def _run_within_rerun_window(run: dict, now: datetime.datetime) -> bool:
    created = run.get("created_at")
    if not isinstance(created, str):
        return False
    try:
        ts = datetime.datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return False
    age = now - ts
    return datetime.timedelta(0) <= age <= datetime.timedelta(days=MAX_RERUN_AGE_DAYS)


def decide_action(
    live: LiveRelease,
    live_catalog_revision: str | None,
    pipeline_runs: list[dict],
    *,
    dispatch_active: bool = False,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    now: datetime.datetime | None = None,
    main_sha: str | None = None,
) -> dict:
    """Pure reconciliation policy for one channel.

    `pipeline_runs` is ordered newest-first (as GitHub Actions API returns it)
    and contains runs of `mac-release-pipeline.yml` on `main`.
    """
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    if live_catalog_revision is not None:
        catalog_key = parse_image_revision(live.channel, live_catalog_revision)
        if catalog_key is None:
            return {
                "channel": live.channel,
                "release_tag": live.release_tag,
                "final_tag_on_rc": live.final_tag_on_rc,
                "action": "alert",
                "alert_kind": "unrecognized-revision",
                "live_catalog_revision": live_catalog_revision,
                "reason": (
                    f"published catalog-{live.channel} has unrecognized evidenceRevision "
                    f"{live_catalog_revision!r}; refusing automatic overwrite"
                ),
            }
        if catalog_key == live.version_key:
            return {
                "channel": live.channel,
                "release_tag": live.release_tag,
                "final_tag_on_rc": live.final_tag_on_rc,
                "action": "up-to-date",
                "live_catalog_revision": live_catalog_revision,
                "reason": f"catalog-{live.channel} already serves {live_catalog_revision}",
            }
        if live.version_key < catalog_key:
            return {
                "channel": live.channel,
                "release_tag": live.release_tag,
                "final_tag_on_rc": live.final_tag_on_rc,
                "action": "alert",
                "alert_kind": "downgrade",
                "live_catalog_revision": live_catalog_revision,
                "reason": (
                    f"live {live.channel} packages ({live.release_tag}) are older than published "
                    f"catalog-{live.channel} ({live_catalog_revision}); refusing automatic downgrade"
                ),
            }

    override_title = override_run_title(live.release_tag, live.final_tag_on_rc)
    all_matching = [
        run for run in pipeline_runs
        if run.get("head_branch") == "main"
        and run.get("display_title") in (live.expected_run_title, override_title)
    ]

    for run in all_matching:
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

    if not all_matching:
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "dispatch",
            "reason": f"no pipeline run exists for {live.expected_run_title!r}; dispatching",
        }

    latest = all_matching[0]
    latest_id = latest.get("id")
    latest_url = latest.get("html_url")
    if latest.get("display_title") == override_title:
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "alert",
            "alert_kind": "manual-override",
            "run_id": latest_id,
            "run_url": latest_url,
            "reason": (
                f"latest pipeline run {latest_id} for {live.release_tag} used custom overrides "
                f"(conclusion={latest.get('conclusion')}); refusing to rerun or replace it with a default run"
            ),
        }

    matching = [run for run in all_matching if run.get("display_title") == live.expected_run_title]
    total_attempts = sum(int(run.get("run_attempt") or 1) for run in matching)
    latest_conclusion = latest.get("conclusion")

    if latest_conclusion == "success":
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "alert",
            "alert_kind": "succeeded-without-publishing",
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
            "alert_kind": "exhausted",
            "run_id": latest_id,
            "run_url": latest_url,
            "reason": (
                f"exhausted {total_attempts} pipeline attempts for {live.expected_run_title!r} "
                f"(latest run {latest_id}: {latest_conclusion})"
            ),
        }

    stale_sha = bool(main_sha and latest.get("head_sha") and latest.get("head_sha") != main_sha)
    if (
        not stale_sha
        and latest_conclusion in ("failure", "timed_out")
        and latest_id is not None
        and _run_within_rerun_window(latest, current_time)
    ):
        return {
            "channel": live.channel,
            "release_tag": live.release_tag,
            "final_tag_on_rc": live.final_tag_on_rc,
            "action": "rerun-failed",
            "run_id": latest_id,
            "run_attempt": int(latest.get("run_attempt") or 1),
            "run_url": latest_url,
            "mac_revision": len(all_matching) + 1,
            "reason": f"re-running failed jobs on run {latest_id} (attempt {total_attempts + 1}/{max_attempts})",
        }

    next_rev = len(all_matching) + 1
    stale_note = f" (run SHA {str(latest.get('head_sha'))[:8]} lags main {main_sha[:8]})" if stale_sha else ""
    return {
        "channel": live.channel,
        "release_tag": live.release_tag,
        "final_tag_on_rc": live.final_tag_on_rc,
        "action": "dispatch",
        "mac_revision": next_rev,
        "reason": f"latest run {latest_id} ended with {latest_conclusion}{stale_note}; dispatching fresh run "
                  f"(mac-revision={next_rev}, attempt {total_attempts + 1}/{max_attempts})",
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


class GhError(RuntimeError):
    """Error raised when a `gh` subprocess fails, preserving raw stderr
    separately from command arguments (such as numeric run IDs)."""

    def __init__(self, command: tuple[str, ...], stderr: str) -> None:
        self.command = command
        self.stderr = stderr
        super().__init__(f"gh {' '.join(command)} failed: {stderr}")


def gh_json(*args: str) -> object:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise GhError(args[:3], proc.stderr.strip())
    return json.loads(proc.stdout)


def gh_run(*args: str) -> str:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise GhError(args[:3], proc.stderr.strip())
    return proc.stdout.strip()


def fetch_pipeline_runs(repo: str, max_pages: int = MAX_RUN_PAGES) -> list[dict]:
    """Paginate mac-release-pipeline.yml runs on main so unrelated edge runs
    cannot push release attempt history out of the lookup window, deduplicating
    run IDs across pages in case new runs shift page boundaries."""
    runs: list[dict] = []
    seen_ids: set[int] = set()
    for page in range(1, max_pages + 1):
        resp = gh_json(
            "api",
            f"repos/{repo}/actions/workflows/mac-release-pipeline.yml/runs?branch=main&per_page=100&page={page}",
        )
        batch = resp.get("workflow_runs", []) if isinstance(resp, dict) else []
        for run in batch:
            run_id = run.get("id")
            if isinstance(run_id, int):
                if run_id in seen_ids:
                    continue
                seen_ids.add(run_id)
            runs.append(run)
        if len(batch) < 100:
            break
    return runs


def alert_issue_title(channel: str) -> str:
    return f"Release blocked: Mac {channel} catalog behind pkgs.omarchy.org"


def alert_identity_marker(channel: str) -> str:
    return f"<!-- mac-release-reconcile-alert: {channel} -->"


def exhaustion_marker(channel: str, release_tag: str) -> str:
    return f"<!-- reconcile-exhausted: {channel}:{release_tag} -->"


def alert_marker(decision: dict) -> str:
    kind = decision.get("alert_kind") or "blocked"
    return (
        f"<!-- reconcile-key: {decision['channel']}:{decision.get('release_tag', '')}:"
        f"{kind}:{decision.get('run_id', 'none')}:{decision.get('reason', '')} -->"
    )


def ensure_label(repo: str) -> bool:
    proc = subprocess.run(
        ["gh", "label", "create", ALERT_LABEL, "--repo", repo, "--color", "B60205",
         "--description", "Automated Mac release reconciliation exhausted retries", "--force"],
        capture_output=True, text=True, timeout=60,
    )
    if proc.returncode != 0:
        print(f"reconcile_releases: warning: could not ensure label {ALERT_LABEL}: {proc.stderr.strip()}", file=sys.stderr)
        return False
    return True


def _is_bot_authored(record: dict) -> bool:
    user = record.get("user")
    return isinstance(user, dict) and user.get("login") == BOT_LOGIN


def _fetch_issue_comments(repo: str, number: int) -> list[dict]:
    comments: list[dict] = []
    for page in range(1, MAX_ISSUE_PAGES + 1):
        batch = gh_json("api", f"repos/{repo}/issues/{number}/comments?per_page=100&page={page}")
        if not isinstance(batch, list):
            raise RuntimeError(f"unexpected issue comments response for #{number}")
        comments.extend(batch)
        if len(batch) < 100:
            return comments
    raise RuntimeError(f"issue #{number} exceeded {MAX_ISSUE_PAGES} comment pages; deferring reconciliation")


def find_open_alert(repo: str, channel: str) -> dict | None:
    """Locate the bot-authored open reconciliation alert for CHANNEL across
    paginated open issues using its durable body identity marker (resilient to
    issue renames, immune to human-filed issues with the same title, and
    independent of whether label creation succeeded). Raises RuntimeError if
    pagination hits MAX_ISSUE_PAGES without exhausting open issues."""
    id_marker = alert_identity_marker(channel)
    for page in range(1, MAX_ISSUE_PAGES + 1):
        batch = gh_json("api", f"repos/{repo}/issues?state=open&per_page=100&page={page}")
        if not isinstance(batch, list):
            raise RuntimeError("unexpected open issues response from GitHub API")
        for issue in batch:
            if "pull_request" in issue:
                continue
            body = issue.get("body") or ""
            if _is_bot_authored(issue) and id_marker in body:
                number = issue["number"]
                comments = issue.get("comments")
                if not isinstance(comments, list):
                    comments = _fetch_issue_comments(repo, number)
                return {
                    "number": number,
                    "title": issue.get("title"),
                    "url": issue.get("html_url") or issue.get("url"),
                    "user": issue.get("user"),
                    "body": body,
                    "comments": comments,
                    "labels": issue.get("labels") or [],
                }
        if len(batch) < 100:
            return None
    raise RuntimeError(f"open issues exceeded {MAX_ISSUE_PAGES} pages; deferring reconciliation")


def _issue_all_text(issue: dict) -> str:
    """Read ONLY bot-authored issue body and bot-authored comments so untrusted
    human comments cannot forge exhaustion or deduplication markers."""
    parts = [issue.get("body") or ""] if _is_bot_authored(issue) else []
    for comment in (issue.get("comments") or []):
        if isinstance(comment, dict) and _is_bot_authored(comment):
            parts.append(comment.get("body") or "")
    return "\n".join(parts)


def alert_already_recorded(issue: dict, marker: str) -> bool:
    return marker in _issue_all_text(issue)


def issue_records_exhaustion(issue: dict, channel: str, release_tag: str) -> bool:
    return exhaustion_marker(channel, release_tag) in _issue_all_text(issue)


def open_or_update_alert(repo: str, decision: dict) -> None:
    channel = decision["channel"]
    title = alert_issue_title(channel)
    marker = alert_marker(decision)
    extra_markers = [alert_identity_marker(channel), marker]
    if decision.get("alert_kind") == "exhausted" and decision.get("release_tag"):
        extra_markers.append(exhaustion_marker(channel, decision["release_tag"]))
    body = (
        f"Automated reconciliation could not bring `catalog-{channel}.signed.json` up to "
        f"`{decision['release_tag']}`.\n\n"
        f"- **Channel:** `{channel}`\n"
        f"- **Live packages release:** `{decision['release_tag']}` (`final_tag_on_rc={decision['final_tag_on_rc']}`)\n"
        f"- **Alert kind:** `{decision.get('alert_kind') or 'blocked'}`\n"
        f"- **Reason:** {decision['reason']}\n"
        f"- **Latest run:** {decision.get('run_url') or 'none'}\n\n"
        + "\n".join(extra_markers) + "\n"
    )
    has_label = ensure_label(repo)
    existing = find_open_alert(repo, channel)
    if existing is not None:
        if has_label:
            existing_labels = {lbl.get("name") for lbl in (existing.get("labels") or []) if isinstance(lbl, dict)}
            if ALERT_LABEL not in existing_labels:
                try:
                    gh_run("issue", "edit", str(existing["number"]), "--repo", repo, "--add-label", ALERT_LABEL)
                except RuntimeError as error:
                    print(f"reconcile_releases: warning: could not attach label to #{existing['number']}: {error}", file=sys.stderr)
        if alert_already_recorded(existing, marker):
            return
        gh_run("issue", "comment", str(existing["number"]), "--repo", repo, "--body", body)
    else:
        cmd = ["issue", "create", "--repo", repo, "--title", title, "--body", body]
        if has_label:
            cmd += ["--label", ALERT_LABEL]
        gh_run(*cmd)


def close_resolved_alert(repo: str, decision: dict) -> None:
    existing = find_open_alert(repo, decision["channel"])
    if existing is None:
        return
    comment = (
        f"Resolved automatically: `catalog-{decision['channel']}.signed.json` now serves "
        f"`{decision['live_catalog_revision']}` for `{decision['release_tag']}`."
    )
    gh_run("issue", "close", str(existing["number"]), "--repo", repo, "--comment", comment)


def _dispatch_pipeline(repo: str, decision: dict) -> None:
    args = [
        "workflow", "run", "mac-release-pipeline.yml",
        "--repo", repo, "--ref", "main",
        "-f", "dry-run=false",
        "-f", f"release-tag={decision['release_tag']}",
    ]
    if decision["final_tag_on_rc"]:
        args += ["-f", "final-tag-on-rc=true"]
    mac_rev = decision.get("mac_revision")
    if isinstance(mac_rev, int) and mac_rev > 1:
        args += ["-f", f"mac-revision={mac_rev}"]
    gh_run(*args)


RERUN_DEFINITIVE_HTTP_RE = re.compile(r"\bhttp\s+422\b", re.IGNORECASE)
RERUN_DEFINITIVE_PHRASES = (
    "cannot be re-run",
    "cannot be rerun",
    "cannot rerun",
    "workflow run cannot be re-run",
)


def _is_definitive_rerun_rejection(error: RuntimeError) -> bool:
    """Inspect only the GitHub CLI/API stderr (never command arguments such as
    run IDs) to determine whether GitHub definitively rejected the rerun."""
    stderr = error.stderr if isinstance(error, GhError) else str(error)
    if RERUN_DEFINITIVE_HTTP_RE.search(stderr):
        return True
    lowered = stderr.lower()
    return any(phrase in lowered for phrase in RERUN_DEFINITIVE_PHRASES)


def _handle_rerun_error(repo: str, decision: dict, rerun_error: RuntimeError) -> bool:
    """Distinguish a definitively rejected rerun from an ambiguous/lost CLI
    response. Returns True if an error remains unresolved (caller sets
    had_errors), or False when resolved (rerun already active or safely fell
    back to a fresh dispatch). Updates DECISION in place so the reported
    summary reflects what actually happened."""
    run_id = decision["run_id"]
    prev_attempt = int(decision.get("run_attempt") or 1)
    try:
        refreshed = gh_json("api", f"repos/{repo}/actions/runs/{run_id}")
    except Exception as refresh_error:
        decision["action"] = "error"
        decision["reason"] = (
            f"rerun of run {run_id} failed ({rerun_error}) and status refresh failed "
            f"({refresh_error}); deferring to next cycle to avoid duplicate dispatch"
        )
        return True
    if not isinstance(refreshed, dict):
        decision["action"] = "error"
        decision["reason"] = (
            f"rerun of run {run_id} failed ({rerun_error}) and status refresh returned invalid payload; "
            f"deferring to next cycle"
        )
        return True
    refreshed_status = refreshed.get("status")
    raw_attempt = refreshed.get("run_attempt")
    valid_attempt = isinstance(raw_attempt, int) and not isinstance(raw_attempt, bool)
    if refreshed_status in ACTIVE_STATUSES or (valid_attempt and raw_attempt > prev_attempt):
        decision["action"] = "wait"
        decision["reason"] = (
            f"run {run_id} is now {refreshed_status} (attempt {raw_attempt}) after ambiguous "
            f"rerun CLI error; skipping duplicate dispatch"
        )
        return False
    if (
        refreshed_status == "completed"
        and valid_attempt
        and raw_attempt == prev_attempt
        and _is_definitive_rerun_rejection(rerun_error)
    ):
        print(
            f"reconcile_releases: {decision['channel']} rerun of {run_id} was rejected "
            f"({rerun_error}); falling back to fresh dispatch",
            file=sys.stderr,
        )
        _dispatch_pipeline(repo, decision)
        decision["action"] = "dispatch"
        decision["reason"] = f"rerun of run {run_id} was rejected ({rerun_error}); dispatched fresh run"
        return False
    decision["action"] = "error"
    decision["reason"] = (
        f"rerun of run {run_id} failed ({rerun_error}) with refreshed state "
        f"status={refreshed_status!r} attempt={raw_attempt!r} (expected completed/{prev_attempt}); "
        f"deferring to next cycle"
    )
    return True


def _dispatch_recently_active(runs: list[dict], now: datetime.datetime) -> bool:
    """True when release-dispatch.yml is currently running OR finished within
    DISPATCH_SETTLE_SECONDS (covering GitHub Actions' async workflow_dispatch
    run creation lag so reconciliation does not start a duplicate build)."""
    for run in runs:
        if run.get("status") in ACTIVE_STATUSES:
            return True
        updated = run.get("updated_at")
        if isinstance(updated, str):
            try:
                ts = datetime.datetime.strptime(updated, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
            except ValueError:
                continue
            delta = (now - ts).total_seconds()
            if 0 <= delta <= DISPATCH_SETTLE_SECONDS:
                return True
    return False


def execute_reconcile(repo: str, host_spec: str, trust_root: Path, *, dry_run: bool, max_attempts: int) -> tuple[list[dict], bool]:
    """Reconcile rc and stable independently so a failure on one channel never
    prevents reconciling the other. Returns (decisions, had_errors)."""
    decisions: list[dict] = []
    had_errors = False
    now = datetime.datetime.now(datetime.timezone.utc)
    with tempfile.TemporaryDirectory(prefix="omarchy-reconcile-") as tmp:
        # Step 1: Download channel DBs BEFORE querying Actions runs so any
        # package publish observed in omarchy.db has already fired
        # release-dispatch.yml before our workflow snapshots are taken.
        channel_live: dict[str, LiveRelease | None] = {}
        channel_errors: dict[str, Exception] = {}
        for channel in CHANNELS:
            try:
                db_path = Path(tmp) / f"{channel}-omarchy.db"
                download_channel_db(channel, db_path)
                channel_live[channel] = live_channel_release(channel, db_path)
            except Exception as error:
                channel_errors[channel] = error

        # Step 2: Query release-dispatch.yml BEFORE mac-release-pipeline.yml,
        # and read current main SHA so retries never rerun stale pins.
        dispatch_resp = gh_json(
            "api", f"repos/{repo}/actions/workflows/release-dispatch.yml/runs?per_page=10"
        )
        dispatch_runs = dispatch_resp.get("workflow_runs", []) if isinstance(dispatch_resp, dict) else []
        dispatch_active = _dispatch_recently_active(dispatch_runs, now)
        pipeline_runs = fetch_pipeline_runs(repo)
        main_commit = gh_json("api", f"repos/{repo}/commits/main")
        main_sha = main_commit.get("sha") if isinstance(main_commit, dict) and isinstance(main_commit.get("sha"), str) else None

        for channel in CHANNELS:
            if channel in channel_errors:
                error = channel_errors[channel]
                had_errors = True
                decisions.append({
                    "channel": channel,
                    "action": "error",
                    "reason": str(error),
                })
                print(f"reconcile_releases: {channel} failed: {error}", file=sys.stderr)
                continue
            try:
                live = channel_live[channel]
                if live is None:
                    decisions.append({
                        "channel": channel,
                        "action": "skip",
                        "reason": f"live {channel}/aarch64/omarchy.db has no matching omarchy + omarchy-settings release pair",
                    })
                    continue
                live_rev = catalog_evidence_revision(channel, host_spec, trust_root)
                decision = decide_action(
                    live,
                    live_rev,
                    pipeline_runs,
                    dispatch_active=dispatch_active,
                    max_attempts=max_attempts,
                    now=now,
                    main_sha=main_sha,
                )
                # Durable retry cap (read-only lookup, evaluated in BOTH dry-run
                # and live mode so dry-run mirrors live decisions): if an open
                # alert already records exhausted retries for this exact
                # release_tag, refuse BOTH dispatch and rerun-failed even if
                # earlier runs aged out of the 500-run history window.
                if decision["action"] in ("dispatch", "rerun-failed"):
                    existing = find_open_alert(repo, channel)
                    if existing is not None and issue_records_exhaustion(existing, channel, live.release_tag):
                        decision = {
                            "channel": channel,
                            "release_tag": live.release_tag,
                            "final_tag_on_rc": live.final_tag_on_rc,
                            "action": "alert",
                            "alert_kind": "exhausted",
                            "run_id": decision.get("run_id"),
                            "run_url": decision.get("run_url"),
                            "reason": (
                                f"open release-blocked issue #{existing['number']} already records "
                                f"exhausted retries for {live.release_tag}"
                            ),
                        }
                action = None if dry_run else decision["action"]
                if action == "up-to-date":
                    close_resolved_alert(repo, decision)
                elif action == "rerun-failed":
                    try:
                        gh_run("run", "rerun", str(decision["run_id"]), "--failed", "--repo", repo)
                    except RuntimeError as rerun_error:
                        if _handle_rerun_error(repo, decision, rerun_error):
                            had_errors = True
                            print(f"reconcile_releases: {channel} {decision['reason']}", file=sys.stderr)
                elif action == "dispatch":
                    _dispatch_pipeline(repo, decision)
                elif action == "alert":
                    open_or_update_alert(repo, decision)
                decisions.append(decision)
            except Exception as error:
                had_errors = True
                decisions.append({
                    "channel": channel,
                    "action": "error",
                    "reason": str(error),
                })
                print(f"reconcile_releases: {channel} failed: {error}", file=sys.stderr)
    return decisions, had_errors


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify-catalog-current")
    verify.add_argument("--channel", required=True, choices=CHANNELS)
    group = verify.add_mutually_exclusive_group(required=True)
    group.add_argument("--catalog", type=Path)
    group.add_argument("--envelope", type=Path)
    verify.add_argument("--trust-root", type=Path, default=catalog_release.DEFAULT_TRUST_ROOT)
    verify.add_argument("--host", default=None, help="Catalog host to refuse downgrades against (e.g. github-release)")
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
                print(verify_catalog_matches_live(
                    args.channel, catalog_path=args.catalog, envelope_path=args.envelope,
                    trust_root=args.trust_root, db_path=args.db, host_spec=args.host,
                ))
            else:
                with tempfile.TemporaryDirectory(prefix="omarchy-verify-current-") as tmp:
                    db_path = Path(tmp) / f"{args.channel}-omarchy.db"
                    download_channel_db(args.channel, db_path)
                    print(verify_catalog_matches_live(
                        args.channel, catalog_path=args.catalog, envelope_path=args.envelope,
                        trust_root=args.trust_root, db_path=db_path, host_spec=args.host,
                    ))
        elif args.command == "reconcile":
            decisions, had_errors = execute_reconcile(
                args.repo, args.host, args.trust_root, dry_run=args.dry_run, max_attempts=args.max_attempts
            )
            print(json.dumps(decisions, indent=2))
            if had_errors:
                return 1
    except (catalog_release.Refusal, release_dispatch.Refusal, RuntimeError) as error:
        print(f"reconcile_releases: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
