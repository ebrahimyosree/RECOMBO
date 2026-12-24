"""Regression tests for recon.py critical functionality."""

import argparse
import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
import recon  # noqa: E402


def make_runtime(base: Path, raw_config: dict | None = None, **overrides) -> recon.Runtime:
    args = argparse.Namespace(
        output=str(base / "output"),
        config="config.yaml.example",
        domain="example.com",
        company=None,
        wildcard=None,
        list=None,
        phase=None,
        skip=None,
        only=None,
        resume=False,
        force=False,
        no_burp=True,
        no_notify=True,
        threads=None,
        rate=None,
    )
    config = recon.Config(raw=raw_config or {}, script_dir=REPO_ROOT)
    runtime = recon.Runtime(args=args, config=config)
    runtime.workdir = base / "work"
    runtime.workdir.mkdir(parents=True, exist_ok=True)
    for key, value in overrides.items():
        setattr(runtime, key, value)
    return runtime


def make_executable(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class ProcessHelpersTests(unittest.TestCase):
    def setUp(self) -> None:
        import shutil
        self.tmp = Path(recon.tempfile.mkdtemp(prefix="recon_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_run_to_file_captures_stdout_by_default(self) -> None:
        script = make_executable(self.tmp / "tool.py", "print('hello from tool')")
        out = self.tmp / "out.txt"
        rc = recon.run_to_file([sys.executable, str(script)], out)
        self.assertEqual(rc, 0)
        self.assertEqual(out.read_text(encoding="utf-8"), "hello from tool\n")

    def test_run_to_file_does_not_clobber_tool_managed_output(self) -> None:
        script = make_executable(
            self.tmp / "tool.py",
            "import sys\n"
            "out = sys.argv[sys.argv.index('-o') + 1]\n"
            "with open(out, 'w') as fh:\n"
            "    fh.write('a.example.com 1.2.3.4\\n' * 100)\n"
            "sys.stdout.write('BANNER:' + 'X' * 200 + '\\n')\n",
        )
        out = self.tmp / "dns.txt"
        rc = recon.run_to_file([sys.executable, str(script), "-o", str(out)], out, redirect_stdout=False)
        self.assertEqual(rc, 0)
        content = out.read_text(encoding="utf-8")
        self.assertNotIn("BANNER", content)
        self.assertEqual(content.splitlines(), ["a.example.com 1.2.3.4"] * 100)

    def test_run_capture_timeout_reaps_process(self) -> None:
        proc_holder = {}
        original = recon.tracked_popen

        def capture_proc(*args, **kwargs):
            proc = original(*args, **kwargs)
            proc_holder["proc"] = proc
            return proc

        with mock.patch.object(recon, "tracked_popen", side_effect=capture_proc):
            code, output = recon.run_capture([sys.executable, "-c", "import time; time.sleep(10)"], timeout=1)
        self.assertEqual(code, 124)
        self.assertEqual(output, "")
        self.assertIsNotNone(proc_holder["proc"].poll())
        self.assertFalse(recon.PROCESSES.has_running())

    def test_run_to_file_timeout_reaps_process(self) -> None:
        proc_holder = {}
        original = recon.tracked_popen

        def capture_proc(*args, **kwargs):
            proc = original(*args, **kwargs)
            proc_holder["proc"] = proc
            return proc

        with mock.patch.object(recon, "tracked_popen", side_effect=capture_proc):
            code = recon.run_to_file(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                self.tmp / "out.txt",
                timeout=1,
                redirect_stdout=False,
            )
        self.assertEqual(code, 124)
        self.assertIsNotNone(proc_holder["proc"].poll())
        self.assertFalse(recon.PROCESSES.has_running())

    @unittest.skipUnless(Path("/proc/self/fd").exists(), "requires /proc/self/fd")
    def test_temp_file_path_closes_descriptor(self) -> None:
        before = len(list(Path("/proc/self/fd").iterdir()))
        paths = [recon.temp_file_path("recon_fd_test_") for _ in range(10)]
        after = len(list(Path("/proc/self/fd").iterdir()))
        for path in paths:
            path.unlink(missing_ok=True)
        self.assertLessEqual(after - before, 1)


class PhaseTests(unittest.TestCase):
    def setUp(self) -> None:
        import shutil
        self.tmp = Path(recon.tempfile.mkdtemp(prefix="recon_phase_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_ports_phase_uses_valid_nmap_output_flag(self) -> None:
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        make_executable(bin_dir / "naabu", "print('example.com:80')")
        recorded = self.tmp / "nmap_args.txt"
        make_executable(
            bin_dir / "nmap",
            "import sys\n"
            f"open({str(recorded)!r}, 'w').write(' '.join(sys.argv[1:]))\n"
            "if '-o' in sys.argv[1:]:\n"
            "    sys.exit(2)\n"
            "out = sys.argv[sys.argv.index('-oN') + 1]\n"
            "open(out, 'w').write('NMAP_OK\\n')\n",
        )
        runtime = make_runtime(self.tmp)
        recon.write_text(recon.path_for(runtime, "03_live_hosts/live.txt"), "https://example.com\n")
        recon.write_text(recon.path_for(runtime, "04_ports/naabu_ports.txt"), "example.com:80\n")

        with mock.patch.dict(os.environ, {"PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", "")}):
            self.assertTrue(recon.ports_phase(runtime))

        args = recorded.read_text(encoding="utf-8")
        self.assertIn("-oN", args)
        self.assertNotIn(" -o ", " " + args + " ")
        self.assertEqual(recon.read_text(recon.path_for(runtime, "04_ports/nmap_services.txt")), "NMAP_OK\n")

    def test_burp_send_interesting_works_independently_of_auto_scan(self) -> None:
        runtime = make_runtime(
            self.tmp,
            raw_config={"burp": {"enabled": True, "api_key": "secret-key", "auto_scan": False, "send_interesting": True}},
        )
        recon.write_text(recon.path_for(runtime, "05_urls/categorized/api_endpoints.txt"), "https://example.com/api\n")
        with mock.patch.object(recon, "http_post", return_value="{}") as post:
            recon.burp_send_interesting(runtime)
        post.assert_called_once()
        self.assertEqual(post.call_args.args[0], "http://127.0.0.1:1337/v0.1/scan")
        self.assertEqual(post.call_args.kwargs["headers"], {"Authorization": "Bearer secret-key"})

    def test_burp_send_to_scanner_does_not_call_without_api_key(self) -> None:
        runtime = make_runtime(self.tmp, raw_config={"burp": {"enabled": True, "api_key": ""}})
        url_file = self.tmp / "urls.txt"
        recon.write_text(url_file, "https://example.com\n")
        with mock.patch.object(recon, "http_post") as post:
            recon.burp_send_to_scanner(runtime, url_file)
        post.assert_not_called()

    def test_notify_escapes_html_characters(self) -> None:
        runtime = make_runtime(
            self.tmp,
            raw_config={"notifications": {"telegram_bot_token": "t", "telegram_chat_id": "c"}},
            target="ex<ample>&co",
            no_notify=False,
        )
        with mock.patch.object(recon, "http_post", return_value="") as post:
            recon.notify(runtime, "phase <done> & ok")
        self.assertEqual(post.call_count, 1)
        payload = post.call_args.args[1]
        self.assertIn("&lt;done&gt; &amp; ok", payload["text"])
        self.assertEqual(payload["parse_mode"], "HTML")


class ConfigAndStateTests(unittest.TestCase):
    def setUp(self) -> None:
        import shutil
        self.tmp = Path(recon.tempfile.mkdtemp(prefix="recon_state_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_load_config_rejects_invalid_yaml_and_non_mapping(self) -> None:
        bad = self.tmp / "bad.yaml"
        bad.write_text("a: [1, 2\n", encoding="utf-8")
        with self.assertRaises(SystemExit) as ctx:
            recon.load_config(str(bad), self.tmp)
        self.assertEqual(ctx.exception.code, 1)

        bad.write_text("- just\n- a list\n", encoding="utf-8")
        with self.assertRaises(SystemExit) as ctx:
            recon.load_config(str(bad), self.tmp)
        self.assertEqual(ctx.exception.code, 1)

    def test_load_config_accepts_example_config(self) -> None:
        cfg = recon.load_config("config.yaml.example", REPO_ROOT)
        self.assertEqual(cfg.get("output", "base_dir"), "./output")
        self.assertEqual(cfg.path("wordlists", "dns_best").endswith("best-dns-wordlist.txt"), True)

    def test_state_atomic_write_and_corrupt_recovery(self) -> None:
        runtime = make_runtime(self.tmp)
        recon.state_mark(runtime, "subdomains", "done")
        self.assertEqual(recon.state_get_status(runtime, "subdomains"), "done")
        self.assertFalse(recon.path_for(runtime, "meta/state.json.tmp").exists())

        recon.write_text(recon.path_for(runtime, "meta/state.json"), "{broken")
        self.assertEqual(recon.load_state(runtime), {})

        recon.write_text(recon.path_for(runtime, "meta/state.json"), "[1, 2, 3]")
        self.assertEqual(recon.load_state(runtime), {})

    def test_state_should_skip_respects_force_and_output(self) -> None:
        runtime = make_runtime(self.tmp)
        recon.write_text(recon.path_for(runtime, "01_subdomains/all_subdomains.txt"), "a.example.com\n")
        recon.state_mark(runtime, "subdomains", "done")
        self.assertTrue(recon.state_should_skip(runtime, "subdomains"))
        runtime.force = True
        self.assertFalse(recon.state_should_skip(runtime, "subdomains"))
        runtime.force = False
        recon.path_for(runtime, "01_subdomains/all_subdomains.txt").unlink()
        self.assertFalse(recon.state_should_skip(runtime, "subdomains"))

    def test_main_root_check_returns_nonzero_exit_code(self) -> None:
        env = dict(os.environ)
        env.pop("ALLOW_ROOT", None)
        code = (
            "import os, runpy, sys; "
            "os.geteuid = lambda: 0; "
            "sys.argv = ['recon.py']; "
            f"runpy.run_path({str(REPO_ROOT / 'recon.py')!r}, run_name='__main__')"
        )
        result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("[FATAL]", result.stderr)


if __name__ == "__main__":
    unittest.main()
