#!/usr/bin/env python3
"""Reserve and expose only this IAM run's unchanged, signed candidate draft."""

import argparse
import base64
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import time
import zipfile

candidate = importlib.import_module("candidate-release")
REPO = candidate.REPOSITORY
WORKFLOW = ".github/workflows/ci.yaml"
JOB = "candidate-release"
RESERVE = "Reserve candidate release without creating a tag or changing latest"
COPY = "Publish only the inspected OCI layout without changing attestations"
RECEIPT = "reservation.json"
BUNDLE = "reservation.sigstore.json"
INVOCATION_OID = "1.3.6.1.4.1.57264.1.21"


def call(args, *, data=None, timeout=30):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=True, timeout=timeout).stdout


def endpoint(path):
    return ["gh", "api", "--hostname", "github.com", f"repos/{REPO}/{path}"]


def api(path, method="GET", body=None, paginate=False):
    args = [*endpoint(path), "--method", method]
    if paginate:
        args += ["--paginate", "--slurp"]
    if body is not None:
        args += ["--input", "-"]
    return json.loads(call(args, data=None if body is None else json.dumps(body).encode()))


def require(condition, message):
    if not condition:
        raise ValueError(f"{message}; hold candidate release for reconciliation")


def matches(value, expected):
    return isinstance(value, dict) and all(key in value and value[key] == item for key, item in expected.items())


def positive_int(value):
    return type(value) is int and value > 0


def only_job(pages, run, attempt):
    jobs = []
    require(isinstance(pages, list) and pages, "missing job pages")
    for page in pages:
        require(isinstance(page, dict) and isinstance(page.get("jobs"), list) and
                len(page["jobs"]) <= 100 and type(page.get("total_count")) is int,
                "incomplete job inventory")
        jobs.extend(page["jobs"])
    require(all(page["total_count"] == len(jobs) for page in pages) and
            all(isinstance(job, dict) and positive_int(job.get("id")) for job in jobs) and
            len({job["id"] for job in jobs}) == len(jobs), "incomplete or duplicated job inventory")
    publisher = [job for job in jobs if job.get("name") == JOB]
    require(len(publisher) == 1 and matches(publisher[0], {
        "run_id": run, "run_attempt": attempt, "status": "completed",
    }), "cannot identify the exact completed candidate job")
    return publisher[0]


def prior_reservation(job):
    """True if this attempt could have reserved a draft; reject any possible image copy."""
    if job.get("conclusion") == "skipped":
        return False
    steps = job.get("steps")
    require(isinstance(steps, list) and steps and all(isinstance(step, dict) for step in steps),
            "missing candidate steps")

    def item(name):
        found = [step for step in steps if step.get("name") == name]
        require(len(found) == 1 and found[0].get("status") == "completed" and
                isinstance(found[0].get("conclusion"), str), f"missing terminal proof of {name}")
        return found[0]["conclusion"]

    require(item(COPY) == "skipped", "an earlier attempt may have copied the OCI artifact")
    return item(RESERVE) != "skipped"


def verify_invocation(bundle, run, attempt):
    material = bundle["verificationMaterial"]
    require(isinstance(material, dict) and "x509CertificateChain" not in material and "publicKey" not in material,
            "receipt needs the verified single Fulcio leaf")
    leaf = ssl.DER_cert_to_PEM_cert(base64.b64decode(material["certificate"]["rawBytes"], validate=True)).encode()
    openssl = ["openssl", "asn1parse", "-inform", "PEM"]
    outline = call(openssl, data=leaf).decode()
    extensions = re.search(r"^ *\d+:d=2\b[^\n]*cons: cont \[ *3 *\] *\n(.*?)(?=^ *\d+:d=[01]\b|\Z)",
                           outline, re.M | re.S)
    offsets = re.findall(rf"^ *\d+:d=5\b[^\n]*prim: OBJECT +:{re.escape(INVOCATION_OID)} *\n"
                         r" *(\d+):d=5\b[^\n]*prim: OCTET STRING +\[HEX DUMP\]:[0-9A-Fa-f]+$",
                         extensions[1] if extensions else "", re.M)
    require(len(offsets) == 1, "receipt signing certificate needs one Fulcio run invocation URI")
    value = call([*openssl, "-strparse", offsets[0]], data=leaf).decode().strip()
    expected = f"https://github.com/{REPO}/actions/runs/{run}/attempts/{attempt}"
    require(re.fullmatch(rf"0:d=0 +hl=\d+ +l= *\d+ prim: UTF8STRING +:{re.escape(expected)}", value),
            "receipt signing certificate invocation differs from its GitHub run or attempt")


def unpack_artifact(data, digest, directory):
    require(f"sha256:{hashlib.sha256(data).hexdigest()}" == digest, "reservation artifact digest changed")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        require(sorted(item.filename for item in entries) == sorted([RECEIPT, BUNDLE]) and
                all(0 < item.file_size < 256 * 1024 for item in entries), "unexpected reservation artifact contents")
        for entry in entries:
            (directory / entry.filename).write_bytes(archive.read(entry))


class Reservation:
    def __init__(self):
        env = os.environ
        self.tag, self.sha = env["CANDIDATE_TAG"], env["CANDIDATE_SHA"]
        self.run, self.attempt = int(env["GITHUB_RUN_ID"]), int(env["GITHUB_RUN_ATTEMPT"])
        self.workflow, self.workflow_sha = env["GITHUB_WORKFLOW_REF"], env["GITHUB_WORKFLOW_SHA"]
        self.branch = env["GITHUB_REF_NAME"]
        require(env["GITHUB_REPOSITORY"] == REPO and env["GITHUB_JOB"] == JOB and
                env["GITHUB_EVENT_NAME"] == "workflow_dispatch" and env["GITHUB_REF_TYPE"] == "branch" and
                self.branch != "main" and self.workflow == f"{REPO}/{WORKFLOW}@refs/heads/{self.branch}" and
                self.workflow_sha == env["GITHUB_SHA"] and candidate.SHA.fullmatch(self.workflow_sha) and
                0 < self.attempt <= 50 and self.run > 0 and bool(env.get("GH_TOKEN")),
                "unexpected authenticated candidate workflow")
        candidate.validate_identity(self.tag, self.sha, self.sha, self.sha)
        self.directory = Path(env["RUNNER_TEMP"]) / "candidate-reservation"
        self.notes = Path("docs/releases", self.tag + ".md").read_text()
        self.tag_object = self.verify_tag()
        self.attempt_record(self.attempt, "in_progress")

    def git(self, *args):
        return call(["git", *args]).decode().strip()

    def verify_tag(self):
        ref = f"refs/tags/{self.tag}"
        candidate.validate_identity(self.tag, self.sha, self.git("rev-parse", "HEAD"),
                                    self.git("rev-parse", "--verify", f"{ref}^{{commit}}"))
        tag = self.git("rev-parse", "--verify", ref)
        remote = api(f"git/ref/tags/{self.tag}")
        require(matches(remote, {"ref": ref}) and matches(remote.get("object"), {"type": "tag", "sha": tag}),
                "remote candidate tag is not the frozen annotated object")
        signed = api(f"git/tags/{tag}")
        require(matches(signed, {"tag": self.tag, "sha": tag}) and
                matches(signed.get("object"), {"type": "commit", "sha": self.sha}) and
                matches(signed.get("verification"), {"verified": True, "reason": "valid"}),
                "candidate tag object and peeled commit do not have a verified GitHub signature")
        return tag

    def attempt_record(self, attempt, status):
        path = f"actions/runs/{self.run}/attempts/{attempt}"
        result = api(path)
        require(matches(result, {"id": self.run, "run_attempt": attempt, "event": "workflow_dispatch",
                                "head_sha": self.workflow_sha, "head_branch": self.branch, "status": status}) and
                matches(result.get("repository"), {"full_name": REPO}) and
                result.get("path") in (WORKFLOW, f"{WORKFLOW}@refs/heads/{self.branch}"),
                "cannot bind authenticated candidate run attempt")
        return path

    def signed_fields(self, attempt):
        return {"schema": 1, "repository": REPO, "tag": self.tag, "tag_object": self.tag_object, "source": self.sha,
                "workflow_ref": self.workflow, "workflow_sha": self.workflow_sha, "run": self.run, "attempt": attempt}

    def verify_receipt(self, directory, attempt):
        receipt = json.loads((directory / RECEIPT).read_bytes())
        require(matches(receipt, self.signed_fields(attempt)), "reservation receipt belongs to a different candidate")
        call(["bash", "scripts/candidate-reservation-cosign.sh", "verify", str(directory)], timeout=130)
        verify_invocation(json.loads((directory / BUNDLE).read_bytes()), self.run, attempt)
        return receipt

    def artifact_name(self, attempt):
        return f"iam-candidate-reservation-{self.run}-{attempt}"

    def owner(self):
        """Every failed/skipped prior attempt must positively exclude any OCI copy."""
        attempts = []
        for attempt in range(1, self.attempt):
            path = self.attempt_record(attempt, "completed")
            if prior_reservation(only_job(api(f"{path}/jobs?per_page=100", paginate=True), self.run, attempt)):
                attempts.append(attempt)
        if not attempts:
            return None
        pages = api(f"actions/runs/{self.run}/artifacts?per_page=100", paginate=True)
        require(isinstance(pages, list) and pages and all(isinstance(page.get("artifacts"), list)
                                                         for page in pages), "incomplete reservation artifact inventory")
        artifacts = [artifact for page in pages for artifact in page["artifacts"]]
        require(all(page.get("total_count") == len(artifacts) for page in pages) and
                len({artifact["id"] for artifact in artifacts}) == len(artifacts), "incomplete reservation artifact inventory")
        receipts = []
        for attempt in attempts:
            matches_name = [artifact for artifact in artifacts if artifact["name"] == self.artifact_name(attempt)]
            if not matches_name:
                # A later attempt can recheck one already signed owner without recording a new creation.
                require(bool(receipts), "an earlier reservation may have created a draft without an authenticated receipt")
                continue
            require(len(matches_name) == 1, "reservation artifact is ambiguous")
            artifact = matches_name[0]
            require(matches(artifact, {"expired": False}) and matches(artifact.get("workflow_run"), {"id": self.run}) and
                    positive_int(artifact.get("id")) and positive_int(artifact.get("size_in_bytes")) and
                    artifact["size_in_bytes"] < 1024 * 1024, "reservation artifact has no live, authenticated run binding")
            data = call(endpoint(f'actions/artifacts/{artifact["id"]}/zip'))
            require(len(data) == artifact["size_in_bytes"], "reservation artifact size changed")
            with tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                unpack_artifact(data, artifact.get("digest"), directory)
                receipt = self.verify_receipt(directory, attempt)
                receipts.append(receipt)
                require(len(receipts) == 1, "there is more than one candidate reservation receipt")
                for name in (RECEIPT, BUNDLE):
                    (self.directory / name).write_bytes((directory / name).read_bytes())
        return receipts[0]

    def inventory(self):
        found = []
        seen = set()
        for number in range(1, 101):
            page = api(f"releases?per_page=100&page={number}")
            require(isinstance(page, list) and len(page) <= 100, "incomplete release inventory")
            for release in page:
                require(isinstance(release, dict) and type(release.get("tag_name")) is str and
                        type(release.get("draft")) is bool and positive_int(release.get("id")),
                        "invalid release inventory")
                require(release["id"] not in seen, "duplicated release inventory")
                seen.add(release["id"])
                if release["tag_name"] == self.tag:
                    found.append(release)
            # Request the next page explicitly after a full response, even without a Link header.
            if len(page) < 100:
                return found
        raise ValueError("release-list safety limit reached; hold candidate release for reconciliation")

    def fingerprint(self, release):
        author = release.get("author") if isinstance(release, dict) else None
        author_id = author.get("id") if isinstance(author, dict) else None
        require(matches(release, {"tag_name": self.tag, "name": self.tag, "body": self.notes,
                                  "target_commitish": self.sha, "published_at": None, "assets": []}) and
                release.get("draft") is True and release.get("prerelease") is True and
                positive_int(release.get("id")) and positive_int(author_id),
                "candidate draft is changed, populated or published")
        return {"id": release["id"], "target_commitish": self.sha, "author_id": author_id}

    def require_owned(self, owner):
        release_id = owner["id"]
        require(positive_int(release_id), "reservation receipt has no numeric release ID")
        for delay in (1, 2, 4, 0):
            require(self.fingerprint(api(f"releases/{release_id}")) == owner,
                    "the reserved release ID no longer matches GitHub readback")
            assets = api(f"releases/{release_id}/assets?per_page=100&page=1")
            require(assets == [], "reserved candidate release assets are not authoritatively empty")
            require(self.verify_tag() == self.tag_object, "candidate tag moved")
            drafts = self.inventory()
            if drafts:
                require(len(drafts) == 1 and self.fingerprint(drafts[0]) == owner,
                        "the reserved release ID and unchanged draft no longer match GitHub inventory")
                return
            # A matching draft can be readable by ID before it appears in the list.
            if delay:
                time.sleep(delay)
        require(False, "the exact reserved draft is missing from GitHub inventory")

    def record_post(self, state, response=None):
        data = {"state": state, "tag": self.tag, "source": self.sha, "run": self.run, "attempt": self.attempt,
                "notes_sha256": hashlib.sha256(self.notes.encode()).hexdigest()}
        if isinstance(response, dict):
            author = response.get("author")
            author_id = author.get("id") if isinstance(author, dict) else None
            body, assets, date = (response.get(key) for key in ("body", "assets", "created_at"))
            data["response"] = {
                "id": response["id"] if positive_int(response.get("id")) else None,
                "author_id": author_id if positive_int(author_id) else None,
                "tag_matches": response.get("tag_name") == self.tag,
                "name_matches": response.get("name") == self.tag,
                "source_matches": response.get("target_commitish") == self.sha,
                "draft": response.get("draft") is True,
                "prerelease": response.get("prerelease") is True,
                "unpublished": matches(response, {"published_at": None}),
                "asset_count": len(assets) if isinstance(assets, list) else None,
                "notes_sha256": hashlib.sha256(body.encode()).hexdigest() if isinstance(body, str) else None,
                "created_at": date if isinstance(date, str) and re.fullmatch(
                    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", date) else None,
            }
        (self.directory.parent / "candidate-reservation-post.json").write_text(json.dumps(data, sort_keys=True) + "\n")

    def create(self):
        require(not self.inventory(), "an existing release has no authenticated reservation")
        require(self.verify_tag() == self.tag_object, "candidate tag moved")
        # Only the successful POST response supplies the ID. A later tag lookup cannot establish ownership.
        self.record_post("intent")
        created = api("releases", "POST", {"tag_name": self.tag, "target_commitish": self.sha, "name": self.tag,
                                          "body": self.notes, "draft": True, "prerelease": True, "make_latest": "false"})
        self.record_post("response", created)
        return self.fingerprint(created)

    def reserve(self):
        self.directory.mkdir(mode=0o700)
        owner = self.owner()
        candidate.assert_image_absent(REPO, self.tag)
        if owner is not None:
            self.require_owned(owner["release"])
            return
        fingerprint = self.create()
        receipt = self.signed_fields(self.attempt) | {"release": fingerprint}
        (self.directory / RECEIPT).write_text(json.dumps(receipt, sort_keys=True) + "\n")
        call(["bash", "scripts/candidate-reservation-cosign.sh", "sign", str(self.directory)], timeout=130)
        self.verify_receipt(self.directory, self.attempt)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            print(f"artifact={self.artifact_name(self.attempt)}", file=output)

    def verify_owned(self):
        attempt = json.loads((self.directory / RECEIPT).read_bytes())["attempt"]
        require(positive_int(attempt) and attempt <= self.attempt, "invalid reservation signer attempt")
        receipt = self.verify_receipt(self.directory, attempt)
        self.require_owned(receipt["release"])
        return receipt["release"]["id"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("reserve", "before-copy", "expose"))
    phase = parser.parse_args().phase
    reservation = Reservation()
    if phase == "reserve":
        reservation.reserve()
    else:
        release_id = reservation.verify_owned()
        if phase == "before-copy":
            candidate.assert_image_absent(REPO, reservation.tag)
        else:
            result = api(f"releases/{release_id}", "PATCH", {"draft": False, "make_latest": "false"})
            require(matches(result, {"id": release_id, "tag_name": reservation.tag, "draft": False, "prerelease": True}),
                    "release finalization returned an unexpected result")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        print(f"IAM candidate reservation: {error}", file=sys.stderr)
        sys.exit(1)
