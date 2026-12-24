"""Second-stage regression tests: DNS pipeline, resume state, S3 classification, shutdown."""

import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import recon  # noqa: E402

from test_recon import make_executable, make_runtime  # noqa: E402


class FakeResponse:
    def __init__(self, code: int, headers: dict | None = None, body: bytes = b"") -> None:
        self.code = code
        self.headers = headers or {}
        self._body = body
        self.closed = False

    def getcode(self) -> int:
        return self.code

    def read(self, size: int | None = None) -> bytes:
        return self._body[:size] if size else self._body

    def close(self) -> None:
        self.closed = True


class FakeOpener:
    def __init__(self, responses: dict[str, object]) -> None:
        self.responses = responses
        self.requests: list[str] = []

    def open(self, request, timeout: int = 10):
        url = request.full_url if hasattr(request, "full_url") else str(request)
        self.requests.append(url)
        outcome = self.responses.get(url, FakeResponse(404, {"Server": "AmazonS3"}, b"<Error><Code>NoSuchBucket</Code></Error>"))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def s3_http_error(code: int, body: str, headers: dict | None = None) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://example-com.s3.amazonaws.com/",
        code,
        "HTTP Error",
        headers or {},
        io.BytesIO(body.encode("utf-8")),
    )


class DnsPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="recon_dns_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_extract_ip_addresses_ignores_hostnames_and_deduplicates(self) -> None:
        sample = (
            "a.example.com [1.2.3.4]\n"
            "b.example.com [1.2.3.4, 2001:db8::1]\n"
            "1.2.3.5\n"
            "1.2.3.4.example.com\n"
            "not-an-ip [999.1.2.3]\n"
        )
        self.assertEqual(
            recon.extract_ip_addresses(sample),
            ["1.2.3.4", "2001:db8::1", "1.2.3.5"],
        )

    def test_is_ptr_input_accepts_cidrs_ips_and_asn_only(self) -> None:
        for valid in ("1.2.3.0/24", "1.2.3.4", "2001:db8::/32", "AS17012"):
            self.assertTrue(recon.is_ptr_input(valid), valid)
        for invalid in ("a.example.com", "1.2.3.4.evil.com", "", "  ", "<Error>"):
            self.assertFalse(recon.is_ptr_input(invalid), invalid)

    def test_dns_phase_feeds_ips_to_hakrevdns_and_filtered_cidrs_to_dnsx_ptr(self) -> None:
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        calls = self.tmp / "calls.log"

        make_executable(
            bin_dir / "dnsx",
            "import json, sys\n"
            "from pathlib import Path\n"
            "argv = sys.argv[1:]\n"
            f"open({str(calls)!r}, 'a').write('dnsx ' + ' '.join(argv) + '\\n')\n"
            "if '-ptr' in argv:\n"
            "    sys.stdout.write('ptr.example.com\\n')\n"
            "elif '-o' in argv:\n"
            "    out = argv[argv.index('-o') + 1]\n"
            "    Path(out).write_text('a.example.com [1.2.3.4]\\nb.example.com [1.2.3.5]\\n')\n",
        )
        make_executable(
            bin_dir / "asnmap",
            "import sys\n"
            f"open({str(calls)!r}, 'a').write('asnmap ' + ' '.join(sys.argv[1:]) + '\\n')\n"
            "sys.stdout.write('1.2.3.0/24\\nnonsense banner line\\n')\n",
        )
        make_executable(
            bin_dir / "hakrevdns",
            "import sys\n"
            f"open({str(calls)!r}, 'a').write('hakrevdns ' + ' '.join(sys.argv[1:]) + '\\n')\n"
            "sys.stdout.write('rev.example.com\\n')\n",
        )

        runtime = make_runtime(self.tmp)
        recon.write_text(recon.path_for(runtime, "01_subdomains/all_subdomains.txt"), "a.example.com\nb.example.com\n")
        env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ.get("PATH", ""))
        with mock.patch.dict(os.environ, env):
            self.assertTrue(recon.dns_phase(runtime))

        log = calls.read_text(encoding="utf-8").splitlines()
        resolve_calls = [line for line in log if line.startswith("dnsx -l ")]
        self.assertEqual(len(resolve_calls), 1)
        self.assertIn("-a -resp", resolve_calls[0])

        ptr_calls = [line for line in log if " -ptr" in line]
        self.assertEqual(len(ptr_calls), 1)
        ptr_inputs = [line for line in recon.read_text(recon.path_for(runtime, "02_dns/ptr_records.txt")).splitlines() if line.strip()]
        self.assertEqual(ptr_inputs, ["ptr.example.com", "rev.example.com"])

        hak_calls = [line for line in log if line.startswith("hakrevdns ")]
        self.assertEqual(len(hak_calls), 1)
        self.assertEqual(hak_calls[0], "hakrevdns -d -t 200")

        # Verify stdin of hakrevdns and dnsx -ptr via a second run that records stdin.
        stdin_log = self.tmp / "stdin.log"
        for name in ("dnsx", "hakrevdns"):
            make_executable(
                bin_dir / name,
                "import sys\n"
                "from pathlib import Path\n"
                "argv = sys.argv[1:]\n"
                "data = sys.stdin.read() if not sys.stdin.isatty() else ''\n"
                f"open({str(stdin_log)!r}, 'a').write(Path(sys.argv[0]).name + ':' + repr(data) + '\\n')\n"
                "if '-ptr' in argv:\n"
                "    sys.stdout.write('ptr.example.com\\n')\n"
                "elif '-o' in argv:\n"
                "    Path(argv[argv.index('-o') + 1]).write_text('a.example.com [1.2.3.4]\\n')\n"
                "elif name == 'hakrevdns':\n"
                "    sys.stdout.write('rev.example.com\\n')\n",
            )
        # The generated script references `name` only as a placeholder; replace with actual tool name.
        for name in ("dnsx", "hakrevdns"):
            script = bin_dir / name
            script.write_text(script.read_text().replace("elif name == 'hakrevdns':", f"elif '{name}' == 'hakrevdns':"), encoding="utf-8")

        with mock.patch.dict(os.environ, env):
            self.assertTrue(recon.dns_phase(runtime))
        recorded = stdin_log.read_text(encoding="utf-8")
        self.assertIn("dnsx:'1.2.3.0/24\\n'", recorded)
        self.assertIn("hakrevdns:'1.2.3.4\\n'", recorded)
        self.assertNotIn("a.example.com", recorded)


class ResumeStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="recon_state2_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        recon.PROCESSES.reset()

    def test_empty_primary_output_after_success_is_skipped_on_resume(self) -> None:
        runtime = make_runtime(self.tmp)
        recon.write_text(recon.path_for(runtime, "06_content/ffuf_dirs.txt"), "")
        recon.state_mark(runtime, "content", "done")
        self.assertTrue(recon.state_should_skip(runtime, "content"))
        runtime.force = True
        self.assertFalse(recon.state_should_skip(runtime, "content"))

    def test_done_with_no_primary_output_created_is_skipped(self) -> None:
        runtime = make_runtime(self.tmp)
        recon.state_mark(runtime, "content", "done")
        self.assertFalse(recon.path_for(runtime, "06_content/ffuf_dirs.txt").exists())
        self.assertTrue(recon.state_should_skip(runtime, "content"))
        # If the output appears later and disappears again, treat as incomplete.
        recon.write_text(recon.path_for(runtime, "06_content/ffuf_dirs.txt"), "")
        recon.path_for(runtime, "06_content/ffuf_dirs.txt").unlink()
        self.assertTrue(recon.state_should_skip(runtime, "content"))

    def test_failed_incomplete_and_missing_output_are_not_skipped(self) -> None:
        runtime = make_runtime(self.tmp)
        output = recon.path_for(runtime, "01_subdomains/all_subdomains.txt")
        recon.write_text(output, "a.example.com\n")
        recon.state_mark(runtime, "subdomains", "done")
        output.unlink()
        self.assertFalse(recon.state_should_skip(runtime, "subdomains"))

        recon.write_text(output, "a.example.com\n")
        recon.state_mark(runtime, "subdomains", "failed", "timed out")
        self.assertFalse(recon.state_should_skip(runtime, "subdomains"))

        recon.state_mark(runtime, "subdomains", "pending")
        self.assertFalse(recon.state_should_skip(runtime, "subdomains"))

    def test_corrupted_json_primary_output_is_not_skipped(self) -> None:
        runtime = make_runtime(self.tmp)
        for phase, relative, good, bad in (
            ("reporting", "reports/summary.json", '{"target": "example.com"}', "{truncated"),
            ("scoring", "reports/prioritized_targets.json", "[]", "not json"),
        ):
            with self.subTest(phase=phase):
                path = recon.path_for(runtime, relative)
                recon.write_text(path, good)
                recon.state_mark(runtime, phase, "done")
                self.assertTrue(recon.state_should_skip(runtime, phase))
                recon.write_text(path, bad)
                self.assertFalse(recon.state_should_skip(runtime, phase))

    def test_corrupt_state_entries_do_not_crash(self) -> None:
        runtime = make_runtime(self.tmp)
        recon.save_state(runtime, {"subdomains": "done", "dns": ["done"]})
        self.assertEqual(recon.state_get_status(runtime, "subdomains"), "pending")
        self.assertFalse(recon.state_should_skip(runtime, "subdomains"))
        self.assertEqual(recon.state_get_status(runtime, "dns"), "pending")
        self.assertFalse(recon.state_should_skip(runtime, "dns"))

    def test_run_phase_skips_completed_zero_finding_phase(self) -> None:
        runtime = make_runtime(self.tmp)
        calls = {"count": 0}

        def empty_phase(_runtime) -> bool:
            calls["count"] += 1
            recon.write_text(recon.path_for(runtime, "06_content/ffuf_dirs.txt"), "")
            return True

        self.assertTrue(recon.run_phase(runtime, "content", empty_phase))
        self.assertEqual(recon.state_get_status(runtime, "content"), "done")
        self.assertTrue(recon.run_phase(runtime, "content", empty_phase))
        self.assertEqual(calls["count"], 1)
        runtime.force = True
        self.assertTrue(recon.run_phase(runtime, "content", empty_phase))
        self.assertEqual(calls["count"], 2)


class S3DetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="recon_s3_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.host = "example-com.s3.amazonaws.com"
        self.url = f"https://{self.host}/"
        self.s3_headers = {"Server": "AmazonS3", "x-amz-request-id": "ABC123", "x-amz-id-2": "XYZ"}

    def test_public_listing_is_classified_public(self) -> None:
        body = b"<ListBucketResult xmlns='http://s3.amazonaws.com/doc/2006-03-01/'><Name>example-com</Name></ListBucketResult>"
        opener = FakeOpener({self.url: FakeResponse(200, self.s3_headers, body)})
        self.assertEqual(recon.classify_s3_bucket("example-com", opener=opener), "public")

    def test_existing_bucket_private_is_not_accessible(self) -> None:
        body = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message><RequestId>abc</RequestId><HostId>def</HostId></Error>"
        opener = FakeOpener({self.url: s3_http_error(403, body, self.s3_headers)})
        self.assertEqual(recon.classify_s3_bucket("example-com", opener=opener), "exists_private")

    def test_nonexistent_bucket(self) -> None:
        body = "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message><RequestId>abc</RequestId></Error>"
        opener = FakeOpener({self.url: s3_http_error(404, body, self.s3_headers)})
        self.assertEqual(recon.classify_s3_bucket("example-com", opener=opener), "nonexistent")

    def test_region_redirect(self) -> None:
        body = "<Error><Code>PermanentRedirect</Code><Message>The bucket you are attempting to access must be addressed using the specified endpoint.</Message><RequestId>abc</RequestId></Error>"
        headers = dict(self.s3_headers, **{"x-amz-bucket-region": "eu-west-1"})
        opener = FakeOpener({self.url: s3_http_error(301, body, headers)})
        self.assertEqual(recon.classify_s3_bucket("example-com", opener=opener), "region_redirect")

    def test_bare_403_and_unexpected_responses_are_ignored(self) -> None:
        cases = {
            "bare 403": s3_http_error(403, "<html>Forbidden</html>", {"Server": "nginx"}),
            "403 without accessdenied": s3_http_error(403, "<Error><Code>SignatureDoesNotMatch</Code></Error>", self.s3_headers),
            "bare 301": s3_http_error(301, "", {"Location": "https://other.example/"}),
            "generic 200": FakeResponse(200, {"Server": "nginx", "Content-Type": "text/html"}, b"<html>hello</html>"),
            "404 without S3 signature": s3_http_error(404, "not found", {"Server": "nginx"}),
        }
        for label, outcome in cases.items():
            with self.subTest(label=label):
                opener = FakeOpener({self.url: outcome})
                self.assertIsNone(recon.classify_s3_bucket("example-com", opener=opener))

    def test_network_errors_are_ignored(self) -> None:
        for error in (urllib.error.URLError("connection refused"), TimeoutError("timed out"), OSError("reset")):
            with self.subTest(error=type(error).__name__):
                opener = FakeOpener({self.url: error})
                self.assertIsNone(recon.classify_s3_bucket("example-com", opener=opener))

    def test_cloud_phase_only_lists_public_buckets_as_accessible(self) -> None:
        runtime = make_runtime(self.tmp)
        responses = {
            f"https://example-com.s3.amazonaws.com/": FakeResponse(
                200, self.s3_headers, b"<ListBucketResult><Name>example-com</Name></ListBucketResult>"
            ),
            f"https://www-example-com.s3.amazonaws.com/": s3_http_error(
                403, "<Error><Code>AccessDenied</Code><RequestId>abc</RequestId><HostId>def</HostId></Error>", self.s3_headers
            ),
            f"https://dev-example-com.s3.amazonaws.com/": s3_http_error(
                404, "<Error><Code>NoSuchBucket</Code><RequestId>abc</RequestId></Error>", self.s3_headers
            ),
            f"https://staging-example-com.s3.amazonaws.com/": urllib.error.URLError("dns failure"),
            f"https://backup-example-com.s3.amazonaws.com/": s3_http_error(403, "<html>Forbidden</html>", {"Server": "nginx"}),
            f"https://assets-example-com.s3.amazonaws.com/": s3_http_error(
                301,
                "<Error><Code>PermanentRedirect</Code></Error>",
                dict(self.s3_headers, **{"x-amz-bucket-region": "us-west-2"}),
            ),
        }
        with mock.patch.object(recon.urllib.request, "build_opener", return_value=FakeOpener(responses)):
            self.assertTrue(recon.cloud_phase(runtime))

        accessible = recon.read_text(recon.path_for(runtime, "10_cloud/accessible_buckets.txt"))
        status = recon.read_text(recon.path_for(runtime, "10_cloud/bucket_status.txt"))
        self.assertEqual(accessible, "example-com.s3.amazonaws.com -> HTTP 200 (PUBLIC)\n")
        self.assertIn("www-example-com.s3.amazonaws.com -> EXISTS_PRIVATE", status)
        self.assertIn("assets-example-com.s3.amazonaws.com -> REGION_REDIRECT", status)
        self.assertNotIn("dev-example-com", status)
        self.assertNotIn("backup-example-com", status)
        self.assertNotIn("staging-example-com", status)


class ShutdownTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="recon_shutdown_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        recon.PROCESSES.reset()

    def tearDown(self) -> None:
        recon.PROCESSES.reset()

    def test_terminate_all_and_reap_all_leave_no_zombies(self) -> None:
        sleeping = [recon.run_background([sys.executable, "-c", "import time; time.sleep(30)"]) for _ in range(3)]
        self.assertEqual(len(recon.PROCESSES._processes), 3)
        recon.PROCESSES.terminate_all()
        recon.PROCESSES.reap_all(timeout=5)
        self.assertFalse(recon.PROCESSES.has_running())
        for proc in sleeping:
            self.assertIsNotNone(proc.poll())

    def test_begin_shutdown_blocks_late_process_spawns(self) -> None:
        proc = recon.run_background([sys.executable, "-c", "import time; time.sleep(30)"])
        recon.PROCESSES.begin_shutdown()
        self.assertTrue(recon.SHUTDOWN_EVENT.is_set())
        self.assertTrue(recon.PROCESSES.is_shutting_down)
        with self.assertRaises(RuntimeError):
            recon.tracked_popen([sys.executable, "-c", "import time; time.sleep(30)"])
        recon.PROCESSES.reap_all(timeout=5)
        self.assertIsNotNone(proc.poll())
        self.assertFalse(recon.PROCESSES.has_running())

    def test_logger_lock_is_reentrant_for_signal_handler(self) -> None:
        self.assertIsInstance(recon.LOGGER._lock, type(threading.RLock()))
        with recon.LOGGER._lock:
            recon.LOGGER.info("reentrant log check")

    def test_signal_handler_graceful_shutdown_cleans_children_and_marks_state(self) -> None:
        child_code = (
            "import sys, time\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "import recon\n"
            "from pathlib import Path\n"
            "args = type('A', (), {'output': '', 'config': 'config.yaml.example', 'domain': '', 'company': None, "
            "'wildcard': None, 'list': None, 'phase': None, 'skip': None, 'only': None, "
            "'resume': False, 'force': False, 'no_burp': True, 'no_notify': True, 'threads': None, 'rate': None})()\n"
            "runtime = recon.Runtime(args=args, config=recon.Config(raw={}, script_dir=Path.cwd()))\n"
            "runtime.workdir = Path(sys.argv[1])\n"
            "runtime.current_phase = 'subdomains'\n"
            "recon.state_init(runtime)\n"
            "recon.install_signal_handlers(runtime)\n"
            "proc = recon.run_background([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "open(sys.argv[2], 'w').write(str(proc.pid))\n"
            "while True: time.sleep(0.1)\n"
        )
        pid_file = self.tmp / "child.pid"
        result = subprocess.run(
            [sys.executable, "-c", "import subprocess, time, os, signal, sys; "
             f"p = subprocess.Popen([sys.executable, '-c', {child_code!r}, {str(self.tmp / 'work')!r}, {str(pid_file)!r}]); "
             "time.sleep(1.5); os.kill(p.pid, signal.SIGINT); sys.exit(p.wait(timeout=20))"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 130, result.stderr)
        self.assertIn("Stopping gracefully", result.stdout + result.stderr)
        grandchild_pid = int(pid_file.read_text().strip())
        self.assertFalse(self._pid_alive(grandchild_pid), "grandchild process left running")
        state = json.loads((self.tmp / "work" / "meta" / "state.json").read_text())
        self.assertEqual(state["subdomains"]["status"], "failed")
        self.assertIn("Interrupted by user", state["subdomains"]["error"])

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        # /proc check avoids counting zombies as alive
        stat_path = Path(f"/proc/{pid}/stat")
        if stat_path.exists():
            try:
                return not stat_path.read_text().split(") ", 1)[1].startswith("Z")
            except (OSError, IndexError):
                return True
        return True

    def test_run_phase_retry_sleep_aborts_on_shutdown(self) -> None:
        runtime = make_runtime(self.tmp)
        calls = {"n": 0}

        def failing_phase(_runtime) -> bool:
            calls["n"] += 1
            if calls["n"] == 1:
                runtime.shutdown_in_progress = True
                recon.PROCESSES.begin_shutdown()
            return False

        started = time.monotonic()
        result = recon.run_phase(runtime, "subdomains", failing_phase)
        elapsed = time.monotonic() - started
        self.assertFalse(result)
        self.assertLess(elapsed, 2.0)
        self.assertEqual(recon.state_get_status(runtime, "subdomains"), "pending")


class RegressionIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="recon_reg2_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_probe_phase_does_not_clobber_httpx_output(self) -> None:
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        make_executable(
            bin_dir / "httpx",
            "import sys\n"
            "from pathlib import Path\n"
            "out = sys.argv[sys.argv.index('-o') + 1]\n"
            "Path(out).write_text('https://a.example.com [200] Example\\n' * 100)\n"
            "sys.stdout.write('BANNER:' + 'X' * 200 + '\\n')\n",
        )
        runtime = make_runtime(self.tmp)
        recon.write_text(recon.path_for(runtime, "01_subdomains/all_subdomains.txt"), "a.example.com\n")
        with mock.patch.dict(os.environ, {"PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", "")}):
            self.assertTrue(recon.probe_phase(runtime))
        detailed = recon.read_text(recon.path_for(runtime, "03_live_hosts/live_detailed.txt"))
        self.assertNotIn("BANNER", detailed)
        self.assertEqual(len(detailed.splitlines()), 100)
        self.assertEqual(recon.read_text(recon.path_for(runtime, "03_live_hosts/live.txt")), "https://a.example.com\n")

    def test_ports_phase_does_not_clobber_naabu_or_nmap_output(self) -> None:
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        make_executable(
            bin_dir / "naabu",
            "import sys\n"
            "from pathlib import Path\n"
            "Path(sys.argv[sys.argv.index('-o') + 1]).write_text('a.example.com:80\\n' * 100)\n"
            "sys.stdout.write('BANNER:' + 'X' * 200 + '\\n')\n",
        )
        make_executable(
            bin_dir / "nmap",
            "import sys\n"
            "from pathlib import Path\n"
            "Path(sys.argv[sys.argv.index('-oN') + 1]).write_text('# Nmap 7.94 scan\\n' * 100)\n"
            "sys.stdout.write('Starting Nmap ...\\n')\n",
        )
        runtime = make_runtime(self.tmp)
        recon.write_text(recon.path_for(runtime, "03_live_hosts/live.txt"), "https://a.example.com\n")
        with mock.patch.dict(os.environ, {"PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", "")}):
            self.assertTrue(recon.ports_phase(runtime))
        naabu = recon.read_text(recon.path_for(runtime, "04_ports/naabu_ports.txt"))
        nmap = recon.read_text(recon.path_for(runtime, "04_ports/nmap_services.txt"))
        self.assertNotIn("BANNER", naabu)
        self.assertEqual(len(naabu.splitlines()), 100)
        self.assertNotIn("Starting Nmap", nmap)
        self.assertEqual(len(nmap.splitlines()), 100)


if __name__ == "__main__":
    unittest.main()
