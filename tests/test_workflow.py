import unittest

from localci.model import Refused
from localci.workflow import parse


DEMO = b"""on: workflow_dispatch
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo ok
  tests:
    runs-on: ubuntu-latest
    needs: verify
    strategy:
      fail-fast: false
      matrix:
        shard: ['1', '2']
    steps:
      - run: echo ${{ matrix.shard }}
  gate:
    runs-on: ubuntu-latest
    needs: tests
    steps:
      - run: echo all
"""


class WorkflowTests(unittest.TestCase):
    def test_usage_patterns_shared_by_sources(self):
        plan = parse(DEMO)
        self.assertEqual([j.id for j in plan.jobs], ["verify", "tests--1", "tests--2", "gate"])
        self.assertEqual(plan.jobs[-1].needs, ("tests--1", "tests--2"))
        self.assertEqual(plan.jobs[1].steps[0].run, "echo 1")

    def test_fail_closed_grammar(self):
        cases = [
            DEMO.replace(b"on: workflow_dispatch", b"on: {push: {branches: [main]}}"),
            DEMO.replace(b"on: workflow_dispatch", b"on: [push, push]"),
            DEMO.replace(b"actions/checkout@v4", b"other/pkg@v1"),
            DEMO.replace(b"actions/checkout@v4", b"actions/checkout@v4\n        with: {fetch-depth: 0}"),
            DEMO.replace(b"echo ok", b"echo ${{ secrets.NAME }}"),
            DEMO.replace(b"echo ok", b"echo ${{ matrix.shard }}"),
            DEMO.replace(b"needs: verify", b"needs: gate"),
            DEMO.replace(b"needs: verify", b"needs: [verify, verify]"),
            DEMO.replace(b"fail-fast: false", b"fail-fast: true"),
            DEMO.replace(b"fail-fast: false", b"fail-fast: false\n      max-parallel: 2"),
            DEMO.replace(b"shard: ['1', '2']", b"shard: ['1', '1']"),
            DEMO.replace(b"shard: ['1', '2']", b"shard: ['1', '2']\n        axis: ['a']"),
            DEMO.replace(b"shard: ['1', '2']", b"shard: [1, 2]"),
            DEMO.replace(b"on: workflow_dispatch", b"on: workflow_dispatch\non: push"),
            DEMO.replace(b"jobs:", b"jobs: &set"),
            DEMO.replace(b"runs-on: ubuntu-latest", b"runs-on: made-up"),
            DEMO.replace(b"runs-on: ubuntu-latest", b"runs-on: ubuntu-latest\n    if: true"),
            DEMO.replace(b"runs-on: ubuntu-latest", b"runs-on: ubuntu-latest\n    services: {}"),
            DEMO.replace(b"runs-on: ubuntu-latest", b"runs-on: ubuntu-latest\n    env: {BASH_ENV: x}"),
        ]
        for n, data in enumerate(cases):
            with self.subTest(case=n):
                with self.assertRaises(Refused):
                    parse(data)
