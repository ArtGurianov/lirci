"""Advisory delivery to GitLab.com and Bitbucket Cloud."""
import json
import re
import sqlite3
from time import sleep, time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, build_opener

from .github import NoRedirect
from .intent import transaction
from .model import HEX256, Refused, canonical
from .policy import fields, matches, path_is_relative, repository_id, require
from .publisher import current_decision, delivery_lock
from .receipt import ATTEMPT, private_dir, read_at


def transport(provider, token):
    root, header = {
        "gitlab": ("https://gitlab.com/api/v4", {"PRIVATE-TOKEN": token}),
        "bitbucket": ("https://api.bitbucket.org/2.0", {"Authorization": "Bearer " + token}),
    }[provider]

    def once(method, path, body, missing):
        req = Request(root + path, method=method, data=None if body is None else canonical(body),
                      headers={**header, "Content-Type": "application/json", "Accept": "application/json"})
        try:
            with build_opener(NoRedirect()).open(req, timeout=15) as result:
                data = result.read(8 * 1024 * 1024 + 1)
                require(len(data) <= 8 * 1024 * 1024, "ADVISORY_RESPONSE_LIMIT")
                return json.loads(data)
        except HTTPError as error:
            if error.code == 404 and missing:
                return None
            raise Refused(f"ADVISORY_HTTP_{error.code}") from error
        except (URLError, OSError, ValueError) as error:
            raise Refused("ADVISORY_RESPONSE_UNCONFIRMED") from error

    def request(method, path, body=None, *, missing=False):
        if method == "GET":
            # Reads can be safely retried. Never replay a possibly applied POST.
            for delay in (1, 2):
                try:
                    return once(method, path, body, missing)
                except Refused as error:
                    if str(error) not in {"ADVISORY_RESPONSE_UNCONFIRMED", "ADVISORY_HTTP_429",
                                           "ADVISORY_HTTP_502", "ADVISORY_HTTP_503", "ADVISORY_HTTP_504"}:
                        raise
                    sleep(delay)
        return once(method, path, body, missing)

    return request


class Advisory:
    def __init__(self, config, api):
        self.config, self.api = config, api
        self.gitlab = config["provider"] == "gitlab"
        self.root = (f'/projects/{config["repository_id"]}' if self.gitlab else
                     f'/repositories/{config["repository"]}')

    def get(self, suffix):
        return self.api("GET", self.root + suffix)

    def verify(self, candidate):
        repo = self.get("")
        rid = candidate["repository_id"]
        number = candidate["pull_request"]
        if self.gitlab:
            require(repo["id"] == rid and repo["visibility"] == "private", "ADVISORY_REPOSITORY_CHANGED")
            pr = self.get(f"/merge_requests/{number}")
            require(pr["iid"] == number and pr["state"] == "opened"
                    and pr["source_project_id"] == pr["target_project_id"] == rid, "ADVISORY_CANDIDATE_CHANGED")
            head, base = pr["source_branch"], pr["target_branch"]
            refs = "/repository/branches/"
            field, sha = "commit", "id"
            pipeline = self.get(f'/pipelines/{self.config["pipeline_id"]}')
            require(pipeline["id"] == self.config["pipeline_id"] and pipeline["project_id"] == rid
                    and pipeline["sha"] == candidate["head_sha"] and pipeline["ref"] == head
                    and pipeline["source"] == "external", "ADVISORY_PIPELINE_MISMATCH")
        else:
            require(repo["uuid"] == rid and repo["is_private"] is True, "ADVISORY_REPOSITORY_CHANGED")
            pr = self.get(f"/pullrequests/{number}")
            source, target = pr["source"], pr["destination"]
            require(pr["id"] == number and pr["state"] == "OPEN"
                    and source["repository"]["uuid"] == target["repository"]["uuid"] == rid,
                    "ADVISORY_CANDIDATE_CHANGED")
            head, base = source["branch"]["name"], target["branch"]["name"]
            refs = "/refs/branches/"
            field, sha = "target", "hash"
        require(base == candidate["target_branch"]
                and self.get(refs + quote(head, safe=""))[field][sha] == candidate["head_sha"]
                and self.get(refs + quote(base, safe=""))[field][sha] == candidate["base_sha"],
                "ADVISORY_CANDIDATE_CHANGED")
        return head

    def inspect(self, sha, ref, name):
        if not self.gitlab:
            return self.api("GET", f"{self.root}/commit/{sha}/statuses/build/{name}", missing=True)
        query = urlencode({"pipeline_id": self.config["pipeline_id"], "ref": ref, "name": name,
                           "all": "true", "per_page": 2})
        rows = self.get(f"/repository/commits/{sha}/statuses?{query}")
        require(type(rows) is list and len(rows) <= 1, "ADVISORY_AMBIGUOUS_STATUS")
        return rows[0] if rows else None

    def create(self, sha, ref, name, eligible):
        if self.gitlab:
            return self.api("POST", f"{self.root}/statuses/{sha}",
                            {"ref": ref, "name": name, "pipeline_id": self.config["pipeline_id"],
                             "state": "success" if eligible else "failed"})
        return self.api("POST", f"{self.root}/commit/{sha}/statuses/build",
                        {"key": name, "refname": ref, "name": "LIRCI Advisory",
                         "url": f'https://bitbucket.org/{self.config["repository"]}/commits/{sha}',
                         "state": "SUCCESSFUL" if eligible else "FAILED"})

    def validate(self, row, sha, ref, name, eligible):
        if self.gitlab:
            require(type(row) is dict and row.get("sha") == sha and row.get("ref") == ref
                    and row.get("pipeline_id") == self.config["pipeline_id"]
                    and row.get("author", {}).get("id") == self.config["actor_id"]
                    and row.get("name") == name and type(row.get("id")) is int
                    and row.get("status") == ("success" if eligible else "failed"),
                    "ADVISORY_STATUS_MISMATCH")
            return row["id"], row["status"]
        require(type(row) is dict and row.get("key") == name and row.get("refname") == ref
                and row.get("links", {}).get("self", {}).get("href")
                == f"https://api.bitbucket.org/2.0{self.root}/commit/{sha}/statuses/build/{name}"
                and row.get("state") == ("SUCCESSFUL" if eligible else "FAILED"),
                "ADVISORY_STATUS_MISMATCH")
        return name, row["state"]


def deliver(state, config, request, provider, clock=lambda: int(time())):
    require(matches(ATTEMPT, request), "INVALID_REQUEST_ID")
    name = "lirci-" + request
    with delivery_lock(state):
        with transaction(state) as db:
            decision = current_decision(db, request, config, clock())
            candidate = decision["candidate"]
            ref = provider.verify(candidate)
            sha = candidate["head_sha"]
            eligible = decision["decision"] == "eligible"
            db.execute("""CREATE TABLE IF NOT EXISTS external_deliveries_v3
                (request TEXT PRIMARY KEY, destination BLOB NOT NULL)""")
            destination = canonical(config)
            prior = db.execute("SELECT destination FROM external_deliveries_v3 WHERE request = ?",
                               (request,)).fetchone()
            observed = provider.inspect(sha, ref, name)
            if prior is not None:
                require(prior[0] == destination, "ADVISORY_DESTINATION_CHANGED")
                result, status = provider.validate(observed, sha, ref, name, eligible)
            else:
                require(observed is None, "ADVISORY_STATUS_ALREADY_EXISTS")
                db.execute("INSERT INTO external_deliveries_v3 VALUES (?, ?)", (request, destination))
        if prior is None:
            with transaction(state) as db:
                current_decision(db, request, config, clock())
                require(provider.verify(candidate) == ref, "ADVISORY_CANDIDATE_CHANGED")
                require(provider.inspect(sha, ref, name) is None, "ADVISORY_STATUS_ALREADY_EXISTS")
                current_decision(db, request, config, clock())
                created = provider.create(sha, ref, name, eligible)
                result, status = provider.validate(created, sha, ref, name, eligible)
                confirmed = provider.inspect(sha, ref, name)
                require(provider.validate(confirmed, sha, ref, name, eligible) == (result, status),
                        "ADVISORY_STATUS_MISMATCH")
    return {"schema": 1, "request_id": request, "head_sha": sha, "base_sha": candidate["base_sha"],
            "provider": config["provider"], "status_id": result, "status": status}


def dispatch(args, config):
    gitlab = config["provider"] == "gitlab"
    extra = " pipeline_id actor_id" if gitlab else " repository"
    reason = "ADVISORY_CONFIG_INVALID"
    fields(config, "schema provider repository_id target_branch policy_sha256" + extra, reason)
    require(type(config["schema"]) is int and config["schema"] == 1
            and repository_id(config["provider"], config["repository_id"])
            and path_is_relative(config["target_branch"]) and matches(HEX256, config["policy_sha256"]),
            reason)
    if gitlab:
        require(all(type(config[k]) is int and config[k] > 0 for k in ("pipeline_id", "actor_id")), reason)
    else:
        require(matches(re.compile(r"[a-z0-9_-]+/[a-z0-9_-]+"), config["repository"]), reason)
    with private_dir(args.key.parent) as directory:
        raw = read_at(directory, args.key.name, 4096)
    require(re.fullmatch(rb"[A-Za-z0-9._=-]+\n?", raw) is not None, "ADVISORY_TOKEN_INVALID")
    try:
        return deliver(args.state, config, args.request,
                       Advisory(config, transport(config["provider"], raw.decode().strip())))
    except (sqlite3.Error, KeyError, TypeError, IndexError) as error:
        raise Refused("ADVISORY_STATE_OR_RESPONSE_INVALID") from error
