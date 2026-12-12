import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from prepare import VERSION, require, verify_contents


def gh(*arguments):
    return subprocess.run(["gh", *arguments], check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def api(path):
    result = subprocess.run(["gh", "api", path], text=True, capture_output=True)
    if result.returncode:
        if "HTTP 404" in result.stderr:
            return None
        raise RuntimeError(result.stderr.strip())
    return json.loads(result.stdout)


def require_release_readiness(decision=None):
    readiness = json.loads(Path(__file__).with_name("readiness.json").read_text())
    required = {"physical_nat", "mixed_os_realtime", "game_host_guest"}
    checks = readiness.get("checks", {})
    require(readiness.get("schema") == 1 and required <= checks.keys(), "release readiness evidence is incomplete")
    pending = [name for name in sorted(required) if checks[name].get("status") != "passed" or not checks[name].get("evidence")]
    if pending:
        require(decision is not None and decision.get("owner_approved") is True and
                decision.get("version") == VERSION and decision.get("tag") == f"v{VERSION}" and
                sorted(decision.get("deferred_checks", [])) == pending and bool(decision.get("scope")),
                "pending real-use checks require an explicit version-specific owner release decision: " + ", ".join(pending))
    return pending


def main(directory, commit, decision=None):
    pending = require_release_readiness(decision)
    directory = Path(directory)
    manifest = verify_contents(directory, commit)
    repository = json.loads(gh("repo", "view", "--json", "nameWithOwner"))["nameWithOwner"]
    tag = f"v{VERSION}"
    reference = api(f"repos/{repository}/git/ref/tags/{tag}")
    if reference is not None:
        target = reference["object"]
        for _ in range(4):
            if target["type"] == "commit":
                break
            require(target["type"] == "tag", "release tag has an unexpected object type")
            target = api(f"repos/{repository}/git/tags/{target['sha']}")["object"]
        require(target["type"] == "commit" and target["sha"] == commit,
                "existing release tag points to a different commit")
    release = api(f"repos/{repository}/releases/tags/{tag}")
    if release is not None and release["draft"] and reference is None:
        require(release["target_commitish"] == commit, "existing draft targets another commit")
    if release is not None and not release["draft"]:
        with tempfile.TemporaryDirectory(prefix="lanlink-published-") as temporary:
            gh("release", "download", tag, "--dir", temporary)
            require(verify_contents(temporary, commit) == manifest, "existing public release content differs")
        require(release["name"] == f"LanLink {VERSION}" and not release["prerelease"],
                "existing public release is not the requested official release")
        gh("release", "edit", tag, "--latest")
        print(f"Verified existing release: {release['html_url']}")
        return

    assets = sorted(str(path) for path in directory.iterdir() if path.is_file())
    require(len(assets) == len(manifest["assets"]) + 3, "release directory contains unexpected files")
    if release is None:
        notes = directory.parent / "publication-notes.md"
        body = Path(__file__).with_name(f"{VERSION}.md").read_text()
        body += f"\n소스: `{commit}` · 빌드: `{manifest['build_number']}`\n"
        if decision is not None:
            body += f"\n[빌드·패키지 검증](https://github.com/{repository}/actions/runs/{decision['run_id']})\n"
        if pending:
            body += "\n후속 실사용 검증 (pending): " + ", ".join(pending) + ".\n"
        notes.write_text(body)
        gh("release", "create", tag, *assets, "--draft", "--target", commit,
           "--title", f"LanLink {VERSION}", "--notes-file", str(notes))
    else:
        gh("release", "upload", tag, *assets, "--clobber")
    with tempfile.TemporaryDirectory(prefix="lanlink-draft-") as temporary:
        gh("release", "download", tag, "--dir", temporary)
        require(verify_contents(temporary, commit) == manifest, "uploaded draft content differs")
    gh("release", "edit", tag, "--draft=false", "--prerelease=false", "--latest")
    published = api(f"repos/{repository}/releases/tags/{tag}")
    require(published is not None and not published["draft"] and not published["prerelease"] and
            len(published["assets"]) == len(manifest["assets"]) + 3,
            "release was not published with every verified asset")
    require(api(f"repos/{repository}/git/ref/tags/{tag}")["object"]["sha"] == commit,
            "published tag source differs from verified packages")
    require(api(f"repos/{repository}/releases/latest")["id"] == published["id"], "release is not the latest official release")
    print(f"Published {published['html_url']}")


def publish_request(path):
    request = json.loads(Path(path).read_text())
    commit, run_id = request.get("source_commit", ""), request.get("run_id")
    require(request.get("schema") == 1 and request.get("version") == VERSION and
            request.get("tag") == f"v{VERSION}" and request.get("owner_approved") is True and
            re.fullmatch(r"[0-9a-f]{40}", commit) and type(run_id) is int and run_id > 0,
            "invalid official publication request")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == commit,
            "publisher must check out the exact source commit")
    require_release_readiness(request)
    base = "repos/" + os.environ["GH_REPO"]
    run = api(f"{base}/actions/runs/{run_id}")
    require(run is not None and run["head_sha"] == commit and run["head_branch"] == "main" and
            run["event"] == "push" and run["path"] == ".github/workflows/build.yml" and
            run["status"] == "completed" and run["conclusion"] == "success",
            "source run is not a successful main build for the requested commit")
    required = {"windows-latest", "ubuntu-24.04", "macOS native client", "Linux x64 relay (glibc 2.34)",
                "Relay on Ubuntu 22.04", "Relay on Debian 12", f"Verify {VERSION} release packages"}
    jobs = api(f"{base}/actions/runs/{run_id}/jobs?filter=latest&per_page=100")["jobs"]
    require(required <= {j["name"] for j in jobs if j["conclusion"] == "success"},
            "required native build/package jobs have not all succeeded")
    require(api(f"{base}/compare/{commit}...main")["status"] in ("ahead", "identical"),
            "source commit is not an ancestor of main")
    with tempfile.TemporaryDirectory(prefix="lanlink-official-") as temporary:
        directory = Path(temporary) / "assets"
        gh("run", "download", str(run_id), "--name", f"LanLink-{VERSION}-release", "--dir", str(directory))
        main(directory, commit, request)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", nargs="?")
    parser.add_argument("commit", nargs="?")
    parser.add_argument("--request", type=Path)
    arguments = parser.parse_args()
    if arguments.request:
        require(not arguments.directory and not arguments.commit, "use a request or directory/commit")
        publish_request(arguments.request)
    else:
        require(arguments.directory and arguments.commit, "directory and commit are required")
        main(arguments.directory, arguments.commit)
