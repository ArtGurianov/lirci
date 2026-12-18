"""Repository-scoped GitHub App transport for advisory Checks."""

from base64 import urlsafe_b64encode
import http.client
import json
import subprocess
from time import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .model import Refused, canonical
from .policy import require


class AmbiguousWrite(Refused):
    """GitHub may have applied the write even though the response was lost."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def api(method, path, token, body=None):
    request = Request("https://api.github.com" + path, method=method,
                      data=None if body is None else canonical(body),
                      headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                               "X-GitHub-Api-Version": "2026-03-10", "Content-Type": "application/json"})
    try:
        with build_opener(NoRedirect()).open(request, timeout=12) as response:
            data = response.read(8 * 1024 * 1024 + 1)
            if len(data) > 8 * 1024 * 1024:
                raise ValueError("Response too large")
            return json.loads(data)
    except HTTPError as error:
        if method != "GET" and (error.code in {408, 429} or error.code >= 500):
            raise AmbiguousWrite("GITHUB_WRITE_RESPONSE_UNCERTAIN") from error
        raise Refused(f"GITHUB_HTTP_{error.code}") from error
    except (URLError, OSError, http.client.HTTPException, ValueError) as error:
        if method != "GET":
            raise AmbiguousWrite("GITHUB_WRITE_RESPONSE_UNCERTAIN") from error
        raise Refused("GITHUB_READ_UNAVAILABLE") from error


def app_jwt(app_id, private_key):
    def encoded(value):
        return urlsafe_b64encode(value).rstrip(b"=")

    now = int(time())
    header = encoded(canonical({"alg": "RS256", "typ": "JWT"}))
    payload = encoded(canonical({"iss": str(app_id), "iat": now - 60, "exp": now + 480}))
    message = header + b"." + payload
    signature = subprocess.check_output(
        ["/usr/bin/openssl", "dgst", "-sha256", "-sign", str(private_key)],
        input=message, stderr=subprocess.DEVNULL, timeout=10,
    )
    return (message + b"." + encoded(signature)).decode("ascii")


def app_token(config, private_key):
    jwt = app_jwt(config["app_id"], private_key)
    installation = api("GET", f'/app/installations/{config["installation_id"]}', jwt)
    require(installation["app_id"] == config["app_id"]
            and installation["repository_selection"] == "selected"
            and installation["account"]["login"].lower() == config["repository"].split("/")[0].lower()
            and installation["suspended_at"] is None, "UNEXPECTED_GITHUB_INSTALLATION")
    permissions = {"checks": "write", "pull_requests": "read", "contents": "read"}
    require(installation["permissions"] == {**permissions, "metadata": "read"},
            "UNEXPECTED_GITHUB_APP_PERMISSIONS")
    token = api("POST", f'/app/installations/{config["installation_id"]}/access_tokens', jwt,
                {"repository_ids": [config["repository_id"]], "permissions": permissions})["token"]
    repos = api("GET", "/installation/repositories?per_page=2", token)
    repositories = repos["repositories"]
    require(repos["total_count"] == 1 and len(repositories) == 1
            and repositories[0]["id"] == config["repository_id"]
            and repositories[0]["full_name"].lower() == config["repository"].lower()
            and matches_visibility(repositories[0], config.get("repository_visibility", "private")),
            "UNEXPECTED_GITHUB_TOKEN_SCOPE")
    return token


def matches_visibility(repo, expected):
    return (expected in {"public", "private"} and repo.get("private") is (expected == "private")
            and repo.get("visibility", expected) == expected)


class GitHub:
    def __init__(self, repository, token):
        self.root = "/repos/" + repository
        self.token = token

    def pull(self, number):
        return api("GET", f"{self.root}/pulls/{number}", self.token)

    def branch_sha(self, name):
        branch = api("GET", f"{self.root}/branches/{quote(name, safe='')}", self.token)
        require(branch["name"] == name, "GITHUB_BRANCH_IDENTITY_MISMATCH")
        return branch["commit"]["sha"]

    def find(self, head, name):
        # GitHub's default filter is latest. Reconciliation needs all matching runs.
        for page in range(1, 21):
            query = urlencode({"check_name": name, "filter": "all", "per_page": 100, "page": page})
            result = api("GET", f"{self.root}/commits/{head}/check-runs?{query}", self.token)
            rows = result["check_runs"]
            yield from rows
            if len(rows) < 100:
                return
        raise Refused("GITHUB_RECONCILIATION_LIMIT")

    def create(self, body):
        return api("POST", f"{self.root}/check-runs", self.token, body)

    def get(self, check_id):
        return api("GET", f"{self.root}/check-runs/{check_id}", self.token)

    def update(self, check_id, body):
        return api("PATCH", f"{self.root}/check-runs/{check_id}", self.token, body)
