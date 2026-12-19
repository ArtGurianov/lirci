from argparse import Namespace
from contextlib import contextmanager
import json
from pathlib import Path
import shlex
import tempfile
import unittest

from localci.model import Refused
from localci.resources import dispatch, load_config


ALPINE = "docker.io/library/alpine@sha256:" + "a" * 64
BROWSER = "mcr.microsoft.com/playwright@sha256:" + "b" * 64


class Docker:
    fingerprint = "c" * 64

    def __init__(self):
        self.images = set()
        self.pulls = []
        self.clean = None
        self.platform = "linux/arm64"

    @contextmanager
    def lease(self):
        finish = []
        yield finish
        self.clean = finish == [True]

    def execute(self, script, seconds, limit):
        args = shlex.split(script)
        ref = args[-1]
        if "pull" in args:
            self.pulls.append(ref)
            self.images.add(ref)
            return 0, b""
        if ref not in self.images:
            return 1, b"No such image"
        repo = ref.replace("docker.io/library/", "")
        return 0, json.dumps({"Id": ref.split("@")[-1], "Os": "linux",
                              "Architecture": self.platform.split("/")[-1],
                              "RepoDigests": [repo], "Size": 10}).encode()


class ResourceCacheTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "lirci.resources.yml"
        self.path.write_text(f"""schema: 1
profiles:
  default:
    images: [alpine]
    toolchains: [browser]
images:
  alpine:
    ref: {ALPINE}
    platform: linux/arm64
toolchains:
  browser:
    preset: playwright
    ref: {BROWSER}
    platform: linux/arm64
""")
        self.docker = Docker()

    def cache(self, action):
        return dispatch(Namespace(config=self.path, profile="default", cache_action=action),
                        lambda: self.docker)["resources"]

    def test_warm_hits_and_changed_digest_do_not_repull_unchanged_resources(self):
        self.assertEqual([r["state"] for r in self.cache("status")], ["miss", "miss"])
        self.assertEqual(self.docker.pulls, [])
        first = self.cache("warm")
        self.assertEqual([r["state"] for r in first], ["pulled", "pulled"])
        self.assertEqual([r["state"] for r in self.cache("warm")], ["hit", "hit"])
        self.assertEqual(self.docker.pulls, [ALPINE, BROWSER])
        next_ref = ALPINE.replace("a" * 64, "d" * 64)
        self.path.write_text(self.path.read_text().replace(ALPINE, next_ref))
        retry = self.cache("warm")
        self.assertEqual([r["state"] for r in retry], ["pulled", "hit"])
        self.assertNotEqual(first[0]["resource_sha256"], retry[0]["resource_sha256"])
        self.assertEqual(self.docker.pulls, [ALPINE, BROWSER, next_ref])
        self.assertTrue(self.docker.clean)

    def test_wrong_platform_is_refused(self):
        self.docker.images.add(ALPINE)
        self.docker.platform = "linux/amd64"
        with self.assertRaisesRegex(Refused, "CACHE_IMAGE_MISMATCH"):
            self.cache("status")
        self.assertEqual(self.docker.pulls, [])

    def test_refuses_unpinned_images_undeclared_fields_and_unknown_selection(self):
        original = self.path.read_text()
        for bad in (original.replace(ALPINE, "docker.io/library/alpine:latest"),
                    original.replace(ALPINE, ALPINE + "; true"),
                    original.replace("images: [alpine]", "images: [absent]"),
                    original.replace("schema: 1", "schema: 1\nschema: 1"),
                    original.replace("preset: playwright", "preset: playwright\n    command: echo ok"),
                    original.replace(BROWSER, ALPINE)):
            with self.subTest(bad=bad):
                self.path.write_text(bad)
                with self.assertRaises(Refused):
                    load_config(self.path, "default")
