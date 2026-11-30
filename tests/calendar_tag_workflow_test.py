"""Offline tests of the exact inline calendar job; no credentials or network."""

import io
import pathlib
import re
import textwrap
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError


ROOT = pathlib.Path(__file__).resolve().parents[1]


class FixtureApi:
    def __init__(self, testcase, *exchanges):
        self.testcase = testcase
        self.exchanges = list(exchanges)

    def __call__(self, method, path, body=None):
        expected, response = self.exchanges.pop(0)
        self.testcase.assertEqual((method, path, body), expected)
        return response


class CalendarTagWorkflowTests(unittest.TestCase):
    sha = "a" * 40
    tag = "v2026.01.01.42"
    ref = f"refs/tags/{tag}"
    ref_path = f"/git/ref/tags/{tag}"

    @classmethod
    def setUpClass(cls):
        cls.ci = (ROOT / ".github/workflows/ci.yml").read_text()
        cls.job = cls.ci.split("\n  calendar-tag:\n", 1)[1].split("\n  link-check:", 1)[0]
        script = cls.job.split("          python3 -I - <<'PY'\n", 1)[1].split("\n          PY", 1)[0]
        namespace = {"__name__": "calendar_fixture"}
        exec(compile(textwrap.dedent(script), "ci.yml calendar-tag", "exec"), namespace)
        cls.tag_run = staticmethod(namespace["tag_run"])
        cls.script = namespace

    def test_offline_suite_runs_after_checkout_only_in_readonly_linux_leg(self):
        build = self.ci.split("\n  build-test:\n", 1)[1].split("\n  calendar-tag:", 1)[0]
        command = "python3 -I -B tests/calendar_tag_workflow_test.py -v"
        self.assertIn("push:\n    branches: [ main ]", self.ci)
        self.assertIn("pull_request:\n    branches: [ main ]", self.ci)
        self.assertIn(f"if: runner.os == 'Linux'\n        run: {command}", build)
        self.assertLess(build.index("uses: actions/checkout"), build.index(command))
        self.assertNotIn("permissions:", build)
        self.assertEqual(self.ci.count(command), 1)
        self.assertNotIn(command, self.job)

    def test_job_routes_only_successful_main_pushes_with_scoped_token(self):
        self.assertIn("os: [ ubuntu-latest, macos-latest ]", self.ci)
        self.assertIn("\npermissions:\n  contents: read\n", self.ci)
        self.assertEqual(self.ci.count("contents: write"), 1)
        self.assertIn("needs: build-test", self.job)
        self.assertIn(
            "if: ${{ success() && github.event_name == 'push' && github.ref == 'refs/heads/main' }}",
            self.job,
        )
        self.assertIn("permissions:\n      actions: read\n      contents: write", self.job)
        self.assertIn("GH_TOKEN: ${{ github.token }}", self.job)
        self.assertNotIn("uses:", self.job)
        self.assertNotIn("checkout", self.job)
        self.assertIn('os.environ["GITHUB_SHA"]', self.job)
        self.assertIn('os.environ["GITHUB_RUN_NUMBER"]', self.job)
        self.assertNotIn("GITHUB_RUN_ATTEMPT", self.job)

    def test_release_trigger_excludes_calendar_tags(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        pattern = re.search(r"^    tags: \['([^']+)'\]$", workflow, re.M)[1]
        self.assertEqual(pattern, "v[0-9]+.[0-9]+.[0-9]+")
        # GitHub's documented + applies to the preceding character class;
        # periods are literals, unlike in a regular expression.
        matcher = re.compile(pattern.replace(".", r"\."))
        for tag in ("v0.4.0", "v12.34.56"):
            self.assertIsNotNone(matcher.fullmatch(tag))
        for tag in (self.tag, "v0.4.0-rc.1", "v0.4", "v1x2x3"):
            self.assertIsNone(matcher.fullmatch(tag))

        validation = workflow.split("Validate stable tag and package version", 1)[1]
        validation = validation.split("      - name: Build (release)", 1)[0]
        self.assertIn(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$", validation)
        self.assertIn("cargo metadata --format-version 1 --no-deps", validation)
        self.assertIn('[[ "$tag" == "v$version" ]]', validation)

    def metadata(self, **overrides):
        values = {
            "id": 12345,
            "run_number": 42,
            "head_sha": self.sha,
            "head_branch": "main",
            "event": "push",
            "created_at": "2026-01-02T00:15:00+02:00",
            "run_started_at": "2026-01-04T00:01:00Z",
            "run_attempt": 3,
        }
        return ("GET", "/actions/runs/12345", None), (200, values | overrides)

    def get_ref(self, status, value=None):
        return ("GET", self.ref_path, None), (status, value)

    def create_ref(self, status, value=None):
        return ("POST", "/git/refs", {"ref": self.ref, "sha": self.sha}), (status, value)

    def record(self, **overrides):
        return {"ref": self.ref, "object": {"type": "commit", "sha": self.sha} | overrides}

    def check_run(self, *exchanges, fails=False, metadata=None):
        fixture = FixtureApi(self, metadata or self.metadata(), *exchanges)
        if fails:
            with self.assertRaises(RuntimeError):
                self.tag_run(fixture, "12345", "42", self.sha)
        else:
            self.assertEqual(self.tag_run(fixture, "12345", "42", self.sha), self.tag)
        self.assertEqual(fixture.exchanges, [])

    def test_new_ref_uses_run_creation_date_in_utc_and_exact_tested_sha(self):
        self.check_run(self.get_ref(404), self.create_ref(201, self.record()))

    def test_z_timestamp_and_four_digit_year(self):
        self.check_run(
            self.get_ref(200, self.record()), metadata=self.metadata(created_at="2026-01-01T22:15:00Z")
        )
        tag = "v0001.01.01.42"
        ref = f"refs/tags/{tag}"
        fixture = FixtureApi(
            self,
            self.metadata(created_at="0001-01-01T00:00:00Z"),
            (("GET", f"/git/ref/tags/{tag}", None), (200, self.record() | {"ref": ref})),
        )
        self.assertEqual(self.tag_run(fixture, "12345", "42", self.sha), tag)
        self.assertEqual(fixture.exchanges, [])

    def test_reruns_keep_the_same_ref(self):
        for attempt in (1, 2, 9):
            self.check_run(
                self.get_ref(200, self.record()),
                metadata=self.metadata(run_attempt=attempt, run_started_at="2026-02-01T04:00:00Z"),
            )

    def test_existing_ref_must_be_exact_and_lightweight(self):
        for record in (
            self.record(sha="b" * 40),
            self.record(type="tag"),
            self.record() | {"ref": f"{self.ref}-other"},
        ):
            with self.subTest(record=record):
                self.check_run(self.get_ref(200, record), fails=True)

    def test_concurrent_create_requires_an_exact_successful_reread(self):
        for status in (409, 422):
            self.check_run(
                self.get_ref(404), self.create_ref(status), self.get_ref(200, self.record())
            )
            for response in (
                self.get_ref(200, self.record(sha="b" * 40)),
                self.get_ref(404),
                self.get_ref(503),
            ):
                self.check_run(self.get_ref(404), self.create_ref(status), response, fails=True)

    def test_other_errors_never_trigger_write_or_retry(self):
        self.check_run(self.get_ref(403), fails=True)
        self.check_run(self.get_ref(404), self.create_ref(503), fails=True)
        self.check_run(self.get_ref(404), self.create_ref(201, self.record(sha="b" * 40)), fails=True)
        self.check_run(fails=True, metadata=(("GET", "/actions/runs/12345", None), (503, None)))

    def test_invalid_or_mismatched_metadata_fails_before_ref_lookup(self):
        for override in (
            {"head_sha": "b" * 40},
            {"run_number": 43},
            {"id": 54321},
            {"created_at": "2026-01-01"},
            {"created_at": "not a timestamp"},
            {"event": "pull_request"},
            {"head_branch": "feature"},
        ):
            with self.subTest(override=override):
                self.check_run(fails=True, metadata=self.metadata(**override))

    def test_malformed_timestamp_rejected_before_ref_lookup(self):
        for timestamp in (
            None,
            "2026-01-01 01:02:03Z",
            "2026-01-01T01:02:03",
            "2026-01-01T01:02Z",
            "2026-01-01T01:02:03.123Z",
            "2026-01-01T01:02:03+0200",
            "2026-01-01T01:02:03+02:99",
            "2026-01-01T01:02:03-24:00",
            "2026-02-31T01:02:03Z",
            "0000-01-01T01:02:03Z",
            "0001-01-01T00:00:00+01:00",
        ):
            with self.subTest(timestamp=timestamp):
                self.check_run(fails=True, metadata=self.metadata(created_at=timestamp))

    def test_http_adapter_refuses_redirects_and_sanitizes_failures(self):
        env = {
            "GITHUB_REPOSITORY": "fixture/repo",
            "GITHUB_RUN_ID": "12345",
            "GITHUB_RUN_NUMBER": "42",
            "GITHUB_SHA": self.sha,
            "GH_TOKEN": "dummy-fixture-token",
        }
        cases = (
            (
                HTTPError("https://fixture.invalid", 302, "do-not-print", {}, io.BytesIO()),
                "Workflow run lookup failed (HTTP 302)",
            ),
            (URLError("do-not-print"), "GitHub API request or response failed"),
            (None, "GitHub API request or response failed"),
        )
        for failure, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                response = io.BytesIO(b"do-not-print")
                response.status = 200
                opener = Mock()
                opener.open.side_effect = failure
                opener.open.return_value = response
                builder = Mock(return_value=opener)
                with patch.dict(self.script, os=SimpleNamespace(environ=env), build_opener=builder):
                    with self.assertRaises(RuntimeError) as caught:
                        self.script["main"]()
                self.assertEqual(str(caught.exception), diagnostic)
                opener.open.assert_called_once()
                request = opener.open.call_args.args[0]
                self.assertEqual(request.method, "GET")
                self.assertTrue(request.full_url.endswith("/actions/runs/12345"))
                handler = builder.call_args.args[0]
                self.assertIsNone(handler.redirect_request(None, None, 302, "", {}, ""))


if __name__ == "__main__":
    unittest.main()
