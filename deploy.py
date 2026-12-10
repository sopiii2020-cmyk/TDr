"""Deploy this project to your GitHub account via the REST API.

Usage (run from the project folder or anywhere):
    GH_TOKEN=ghp_xxx python3 deploy.py

- Creates the public repo <login>/TDr if it does not exist.
- Uploads every file of this folder (except __pycache__) to branch main.
- Needs a classic token with repo + workflow scopes (or a fine-grained token
  with "Contents: read/write" and "Workflows: read/write" permissions).

After deploying: open the repo, go to Actions and press "Run workflow" once.
"""

import base64
import os
import sys

import requests

REPO_NAME = "TDr"
DESCRIPTION = ("Automated MTProto (Telegram) proxy finder - top 20 by "
               "ping/delay, every 6 hours")
BRANCH = "main"
COMMIT_MESSAGE = "TDr: automated MTProto proxy finder (collect, probe, rank top20, deliver)"

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
SKIP_DIRS = {"__pycache__", ".git"}
SKIP_FILES = {os.path.basename(os.path.abspath(__file__))}


def api(token, path, method="GET", **kwargs):
    url = f"https://api.github.com{path}"
    headers = {"Authorization": f"Bearer {token}",
               "Accept": "application/vnd.github+json"}
    return requests.request(method, url, headers=headers, timeout=60, **kwargs)


def collect_files():
    files = []
    for root, dirs, names in os.walk(PROJECT_DIR):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            if name in SKIP_FILES:
                continue
            full = os.path.join(root, name)
            rel = os.path.relpath(full, PROJECT_DIR).replace(os.sep, "/")
            files.append(rel)
    return sorted(files)


def main() -> int:
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        # fallback: allow passing the token via stdin
        try:
            token = sys.stdin.readline().strip()
        except Exception:
            token = ""
    if not token:
        print("ERROR: set GH_TOKEN environment variable or pipe token via stdin")
        print("  example: printf '%s' ghp_xxx | python3 deploy.py")
        return 1

    me = api(token, "/user").json()
    login = me.get("login")
    if not login:
        print("ERROR: token invalid or expired:", me.get("message"))
        return 1
    print(f"Uploading as {login} -> repo {login}/{REPO_NAME}")

    status = api(token, f"/repos/{login}/{REPO_NAME}").status_code
    if status == 404:
        resp = api(token, "/user/repos", "POST", json={
            "name": REPO_NAME, "description": DESCRIPTION,
            "private": False, "auto_init": False})
        if resp.status_code not in (200, 201):
            print("ERROR creating repo:", resp.status_code, resp.text[:300])
            return 1
        print("Repository created.")
    else:
        print(f"Repository already exists (HTTP {status}); updating files.")

    failures = []
    for rel in collect_files():
        full = os.path.join(PROJECT_DIR, rel)
        with open(full, "rb") as fh:
            content = base64.b64encode(fh.read()).decode()
        body = {"message": f"add {rel}", "content": content, "branch": BRANCH}
        existing = api(token, f"/repos/{login}/{REPO_NAME}/contents/{rel}?ref={BRANCH}")
        if existing.status_code == 200:
            body["sha"] = existing.json()["sha"]
        resp = api(token, f"/repos/{login}/{REPO_NAME}/contents/{rel}",
                   "PUT", json=body)
        if resp.status_code in (200, 201):
            print(f"  ok   {rel}")
        else:
            failures.append(rel)
            print(f"  FAIL {rel}: {resp.status_code} {resp.text[:200]}")

    if failures:
        print("FAILED files:", failures)
        return 1
    print("ALL files uploaded.")
    print(f"Next: https://github.com/{login}/{REPO_NAME}/actions -> Run workflow")
    return 0


if __name__ == "__main__":
    sys.exit(main())
