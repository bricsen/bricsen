#!/usr/bin/env python3
"""Say whether a block's re-run job passed in this workflow run.

    scripts/rerun_job.py NAME@VERSION

Asks GitHub for the jobs of the run this is called from (GITHUB_REPOSITORY,
GITHUB_RUN_ID, GITHUB_API_URL, and a GITHUB_TOKEN that may read actions) and
looks for the job named "Re-run NAME@VERSION". It prints that job's address
and exits 0 only when there is exactly one such job and it succeeded the last
time it ran in this run. A job that was not run again in a later attempt
keeps the outcome it had.

This is what says a block's proofs were reproduced. A result file cannot say
it: a job that runs one publisher's commands could leave a file under another
block's name. No job can set another job's outcome.
"""
import json
import os
import re
import sys
import urllib.request

BLOCK = re.compile(r"[a-z0-9][a-z0-9-]*@[0-9A-Za-z.+-]+")


def fail(msg):
    print(f"rerun_job: {msg}", file=sys.stderr)
    sys.exit(2)


def main():
    if len(sys.argv) != 2 or not BLOCK.fullmatch(sys.argv[1]):
        fail("usage: rerun_job.py NAME@VERSION")
    want = f"Re-run {sys.argv[1]}"
    try:
        api, repo, run, token = (os.environ[k] for k in
                                 ("GITHUB_API_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_TOKEN"))
    except KeyError as e:
        fail(f"{e.args[0]} is not set")
    if not api.startswith("https://") or not run.isdigit():
        fail("GITHUB_API_URL is not https, or GITHUB_RUN_ID is not a number")

    found, page = [], 1
    while True:
        req = urllib.request.Request(
            f"{api}/repos/{repo}/actions/runs/{run}/jobs?filter=latest&per_page=100&page={page}",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"})
        with urllib.request.urlopen(req, timeout=60) as r:
            jobs = json.load(r).get("jobs", [])
        found += [j for j in jobs if j.get("name") == want]
        if len(jobs) < 100:
            break
        page += 1

    if len(found) != 1:
        fail(f"the run has {len(found)} jobs named {want!r}; it takes exactly one")
    job = found[0]
    if job.get("status") != "completed" or job.get("conclusion") != "success":
        fail(f"{want!r} ended as {job.get('conclusion') or job.get('status')}, so its proofs are not reproduced")
    url = job.get("html_url", "")
    if not re.fullmatch(r"https://[A-Za-z0-9./_-]+", url):
        fail("the job has no address")
    print(url)


if __name__ == "__main__":
    main()
