#!/usr/bin/env python3
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import html
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, Sequence

try:
    import yaml
except ImportError as exc:  # pragma: no cover
    print("PyYAML is required. Install with: pip install -r requirements.txt", file=sys.stderr)
    raise SystemExit(1) from exc


VERSION = "2.0.0"
DEFAULT_CONFIG = "config.yaml"
SUBDOMAIN_REGEX = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)
URL_REGEX = re.compile(r"https?://[^ \"'<>\n]+")
PHASE_PRIMARY_OUTPUTS = {
    "subdomains": "01_subdomains/all_subdomains.txt",
    "dns": "02_dns/resolved.txt",
    "probe": "03_live_hosts/live.txt",
    "ports": "04_ports/naabu_ports.txt",
    "urls": "05_urls/all_urls.txt",
    "content": "06_content/ffuf_dirs.txt",
    "js": "07_js/js_urls.txt",
    "params": "08_params/all_params.txt",
    "vulns": "09_vulns/nuclei_all.txt",
    "cloud": "10_cloud/buckets.txt",
    "secrets": "11_secrets/regex_secrets.txt",
    "screenshots": "12_screenshots/gowitness.db",
    "api": "13_api/kiterunner_routes.txt",
    "github": "14_github/gitdorker_results.txt",
    "origins": "15_origins/origin_ips.txt",
    "analyzer": "intelligence/response_anomalies.txt",
    "hypothesis": "intelligence/hypotheses.txt",
    "chaining": "intelligence/bug_chains.txt",
    "scoring": "reports/prioritized_targets.json",
    "decision": "intelligence/decision_report.txt",
    "reporting": "reports/summary.json",
}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def sanitize_target(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", value.lstrip("*."))


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except FileNotFoundError:
        print(f"file not found: {path}")
        return ""
    except PermissionError:
        print(f"permission denied: {path}")
        return ""


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def append_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(content)


def count_lines(path: Path) -> int:
    # Memory-efficient line counting using a generator
    if not path.exists() or path.stat().st_size == 0:
        return 0
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        return sum(1 for _ in handle)


def unique_lines(lines: Iterable[str]) -> list[str]:
    # Deduplicate lines using a set and return them sorted
    items = {line.strip() for line in lines if line and line.strip()}
    return sorted(items)


def unique_file(path: Path) -> None:
    # Read a file, remove duplicates, and write it back
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return
    # Ensure the file ends with a newline if it's not empty
    write_text(path, "\n".join(unique_lines(path.read_text(encoding="utf-8", errors="ignore").splitlines())) + ("\n" if path.stat().st_size else ""))


def file_nonempty(path: Path) -> bool:
    # Check if file exists and has content
    return path.exists() and path.stat().st_size > 0


def first_n_lines(path: Path, limit: int) -> str:
    # Extract a preview of a file (first N lines)
    if not path.exists():
        return ""
    lines: list[str] = []
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for idx, line in enumerate(handle):
            if idx >= limit:
                break
            lines.append(line.rstrip("\n"))
    return "\n".join(lines)


class Logger:
    # Handles colored console output and simultaneous file logging
    COLORS = {
        "info": "\033[0;36m",
        "success": "\033[0;32m",
        "warn": "\033[1;33m",
        "error": "\033[0;31m",
        "reset": "\033[0m",
    }
    PREFIXES = {"info": "[*]", "success": "[+]", "warn": "[!]", "error": "[-]"}

    def __init__(self) -> None:
        self.log_file: Path | None = None
        # RLock also allows the signal handler (main thread) to log while a log call is in progress
        self._lock = threading.RLock()

    def set_log_file(self, path: Path) -> None:
        # Initialize the target file for logging
        self.log_file = path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(exist_ok=True)

    def log(self, level: str, message: str) -> None:
        # Generic logging function that handles console and file output
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            color = self.COLORS.get(level, self.COLORS["reset"])
            prefix = self.PREFIXES.get(level, "[?]")
            print(f"{color}{prefix} {message}{self.COLORS['reset']}")
            if self.log_file:
                with self.log_file.open("a", encoding="utf-8") as handle:
                    handle.write(f"[{ts}] [{level}] {message}\n")

    def info(self, message: str) -> None:
        self.log("info", message)

    def success(self, message: str) -> None:
        self.log("success", message)

    def warn(self, message: str) -> None:
        self.log("warn", message)

    def error(self, message: str) -> None:
        self.log("error", message)


LOGGER = Logger() # Global logger instance


SHUTDOWN_EVENT = threading.Event()


class ProcessRegistry:
    # Keeps track of all running subprocesses (nmap, nuclei, etc.) for cleanup
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._processes: set[subprocess.Popen[str]] = set()
        self._shutting_down = False

    @property
    def is_shutting_down(self) -> bool:
        with self._lock:
            return self._shutting_down

    def _prune_locked(self) -> None:
        self._processes = {proc for proc in self._processes if proc.poll() is None}

    def add(self, process: subprocess.Popen[str]) -> None:
        # Register a new process; refuse late spawns once shutdown has started
        with self._lock:
            if self._shutting_down:
                try:
                    process.terminate()
                except OSError:
                    pass
                raise RuntimeError("Shutdown in progress; refusing to start new processes")
            self._processes.add(process)

    def discard(self, process: subprocess.Popen[str]) -> None:
        # Remove a process from the registry once it finishes
        with self._lock:
            self._processes.discard(process)

    def terminate_all(self) -> None:
        # Soft-stop all registered processes
        with self._lock:
            self._prune_locked()
            for proc in list(self._processes):
                if proc.poll() is None:
                    try:
                        proc.terminate()
                    except OSError:
                        pass

    def kill_all(self) -> None:
        # Force-stop all registered processes (SIGKILL)
        with self._lock:
            self._prune_locked()
            for proc in list(self._processes):
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass

    def reap_all(self, timeout: float = 2.0) -> None:
        # Wait for stopped children so no zombies remain
        with self._lock:
            procs = list(self._processes)
        deadline = time.monotonic() + max(0.0, timeout)
        for proc in procs:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except (subprocess.TimeoutExpired, OSError):
                pass
        with self._lock:
            self._prune_locked()

    def has_running(self) -> bool:
        # Check if any registered processes are still active
        with self._lock:
            self._prune_locked()
            return bool(self._processes)

    def begin_shutdown(self) -> None:
        with self._lock:
            self._shutting_down = True
        SHUTDOWN_EVENT.set()
        self.terminate_all()

    def reset(self) -> None:
        with self._lock:
            self._shutting_down = False
            self._processes.clear()
        SHUTDOWN_EVENT.clear()


PROCESSES = ProcessRegistry() # Global process registry instance


@dataclass
class Config:
    raw: dict
    script_dir: Path

    def get(self, *keys: str, default=None):
        data = self.raw
        for key in keys:
            if not isinstance(data, dict):
                return default
            data = data.get(key)
            if data is None:
                return default
        return data

    def path(self, *keys: str, default: str = "") -> str:
        value = self.get(*keys, default=default) or default
        return str((self.script_dir / value).resolve()) if value and not os.path.isabs(value) else str(value)


@dataclass
class Runtime:
    args: argparse.Namespace
    config: Config
    target: str = ""
    target_mode: str = ""
    target_list: str = ""
    skip_phases: set[str] = field(default_factory=set)
    only_phase: str = ""
    force: bool = False
    resume: bool = False
    no_burp: bool = False
    no_notify: bool = False
    threads_override: int | None = None
    rate_override: int | None = None
    output_base: Path = field(default_factory=Path)
    workdir: Path = field(default_factory=Path)
    current_phase: str = ""
    interrupt_count: int = 0
    shutdown_in_progress: bool = False
    company_domains: list[str] = field(default_factory=list)
    temp_paths: list[Path] = field(default_factory=list)

    def __post_init__(self) -> None:
        output_base = self.args.output or self.config.get("output", "base_dir", default="./output") or "./output"
        self.output_base = (Path(output_base).resolve() if os.path.isabs(output_base) else (self.config.script_dir / output_base).resolve())
        self.force = bool(self.args.force)
        self.resume = bool(self.args.resume)
        self.no_burp = bool(self.args.no_burp)
        self.no_notify = bool(self.args.no_notify)
        self.only_phase = self.args.only or self.args.phase or ""
        self.skip_phases = set((self.args.skip or "").split())
        self.threads_override = self.args.threads
        self.rate_override = self.args.rate
        self.target = self.args.domain or self.args.company or ""
        self.target_list = self.args.list or ""
        if self.args.domain:
            self.target_mode = "single"
        elif self.args.wildcard:
            self.target_mode = "wildcard"
            self.target = self.args.wildcard.lstrip("*.")
        elif self.args.list:
            self.target_mode = "list"
        elif self.args.company:
            self.target_mode = "company"

    @property
    def burp_enabled(self) -> bool:
        if self.no_burp:
            return False
        return bool(self.config.get("burp", "enabled", default=False))

    @property
    def burp_proxy(self) -> str:
        return self.config.get("burp", "proxy", default="http://127.0.0.1:8080")

    @property
    def burp_api_url(self) -> str:
        return self.config.get("burp", "api_url", default="http://127.0.0.1:1337")

    @property
    def burp_api_key(self) -> str:
        return self.config.get("burp", "api_key", default="") or ""

    @property
    def burp_auto_scan(self) -> bool:
        return bool(self.config.get("burp", "auto_scan", default=False))

    @property
    def burp_send_interesting(self) -> bool:
        return bool(self.config.get("burp", "send_interesting", default=True))

    def perf(self, key: str, default: int) -> int:
        if key in {"httpx_threads", "ffuf_threads"} and self.threads_override:
            return self.threads_override
        if key in {"nuclei_rate", "naabu_rate"} and self.rate_override:
            return self.rate_override
        value = self.config.get("performance", key, default=default)
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    def api_key(self, name: str) -> str:
        return str(self.config.get("api_keys", name, default="") or "")

    def wordlist(self, name: str) -> Path:
        value = self.config.path("wordlists", name, default="")
        return Path(value) if value else Path("")

def banner() -> None:
    print(
        "\033[0;36m"
        "ooooooooo.   oooooooooooo   .oooooo.     .oooooo.   ooo        ooooo oooooooooo.    .oooooo.   \n"
        "`888   `Y88. `888'     `8  d8P'  `Y8b   d8P'  `Y8b  `88.       .888' `888'   `Y8b  d8P'  `Y8b  \n"
        " 888   .d88'  888         888          888      888  888b     d'888   888     888 888      888 \n"
        " 888ooo88P'   888oooo8    888          888      888  8 Y88. .P  888   888oooo888' 888      888 \n"
        " 888`88b.     888    \"    888          888      888  8  `888'   888   888    `88b 888      888 \n"
        " 888  `88b.   888       o `88b    ooo  `88b    d88'  8    Y     888   888    .88P `88b    d88' \n"
        "o888o  o888o o888ooooood8  `Y8bood8P'   `Y8bood8P'  o8o        o888o o888bood8P'   `Y8bood8P'  \n\n"

        "                                by EBRAHIM YOSREE     "
    )



def load_config(config_path: str, script_dir: Path) -> Config:
    path = Path(config_path)
    if not path.is_absolute():
        path = (script_dir / path).resolve()
    if not path.exists():
        LOGGER.error(f"Config file not found: {path}")
        raise SystemExit(1)
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError) as exc:
        LOGGER.error(f"Could not read config file {path}: {exc}")
        raise SystemExit(1)
    if not isinstance(data, dict):
        LOGGER.error(f"Config file must contain a YAML mapping: {path}")
        raise SystemExit(1)
    return Config(raw=data, script_dir=script_dir)


def notify(runtime: Runtime, message: str) -> None:
    if runtime.no_notify:
        return
    payload = f"[RECON:{runtime.target or 'unknown'}] {message}"
    telegram_token = runtime.config.get("notifications", "telegram_bot_token", default="")
    telegram_chat = runtime.config.get("notifications", "telegram_chat_id", default="")
    discord_webhook = runtime.config.get("notifications", "discord_webhook", default="")
    slack_webhook = runtime.config.get("notifications", "slack_webhook", default="")
    if telegram_token and telegram_chat:
        http_post(
            f"https://api.telegram.org/bot{telegram_token}/sendMessage",
            {"chat_id": telegram_chat, "text": html.escape(payload), "parse_mode": "HTML"},
            json_mode=False,
        )
    if discord_webhook:
        http_post(discord_webhook, {"content": payload})
    if slack_webhook:
        http_post(slack_webhook, {"text": payload})


def http_get(url: str, headers: dict[str, str] | None = None, timeout: int = 20) -> str:
    request = urllib.request.Request(url, headers=headers or {}, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="ignore")


def http_post(url: str, data: dict | str, headers: dict[str, str] | None = None, timeout: int = 20, json_mode: bool = True) -> str:
    final_headers = dict(headers or {})
    if isinstance(data, dict):
        if json_mode:
            payload = json.dumps(data).encode()
            final_headers.setdefault("Content-Type", "application/json")
        else:
            payload = urllib.parse.urlencode(data).encode()
    else:
        payload = data.encode()
    request = urllib.request.Request(url, headers=final_headers, data=payload, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read().decode("utf-8", errors="ignore")
    except urllib.error.URLError:
        return ""


def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None


def require_tool(name: str) -> bool:
    if not tool_exists(name):
        LOGGER.warn(f"Tool not found: {name}. Skipping related step.")
        return False
    return True


def tracked_popen(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    stdin=None,
    stdout=None,
    stderr=None,
    text: bool = True,
) -> subprocess.Popen[str]:
    if PROCESSES.is_shutting_down:
        raise RuntimeError("Shutdown in progress; refusing to start new processes")
    proc = subprocess.Popen(args, cwd=str(cwd) if cwd else None, stdin=stdin, stdout=stdout, stderr=stderr, text=text)
    PROCESSES.add(proc)
    return proc



def temp_file_path(prefix: str, suffix: str = ".txt") -> Path:
    """Create an exclusive temporary file and return its path (closing the descriptor)."""
    fd, path = tempfile.mkstemp(prefix=prefix, suffix=suffix)
    os.close(fd)
    return Path(path)


def run_capture(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: int | None = None,
    input_text: str | None = None,
) -> tuple[int, str]:
    proc = tracked_popen(
        args,
        cwd=cwd,
        stdin=subprocess.PIPE if input_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        output, _ = proc.communicate(input=input_text, timeout=timeout)
        return proc.returncode, output or ""
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return 124, ""
    finally:
        PROCESSES.discard(proc)


def _run_tracked_to_completion(
    args: Sequence[str],
    *,
    cwd: Path | None,
    timeout: int | None,
    stdout,
) -> int:
    proc = tracked_popen(args, cwd=cwd, stdout=stdout, stderr=subprocess.DEVNULL)
    try:
        proc.wait(timeout=timeout)
        return proc.returncode
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        return 124
    finally:
        PROCESSES.discard(proc)


def run_to_file(
    args: Sequence[str],
    output_file: Path,
    *,
    cwd: Path | None = None,
    timeout: int | None = None,
    append: bool = False,
    redirect_stdout: bool = True,
) -> int:
    """Run a tool, capturing stdout to output_file unless the tool writes the file itself."""
    output_file.parent.mkdir(parents=True, exist_ok=True)
    if not redirect_stdout:
        return _run_tracked_to_completion(args, cwd=cwd, timeout=timeout, stdout=subprocess.DEVNULL)
    mode = "a" if append else "w"
    with output_file.open(mode, encoding="utf-8") as handle:
        return _run_tracked_to_completion(args, cwd=cwd, timeout=timeout, stdout=handle)


def run_pipe_to_file(
    producer: Sequence[str],
    consumer: Sequence[str],
    output_file: Path,
    *,
    timeout: int | None = None,
) -> int:
    output_file.parent.mkdir(parents=True, exist_ok=True)
    with output_file.open("w", encoding="utf-8") as handle:
        p1 = tracked_popen(producer, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p2 = tracked_popen(consumer, stdin=p1.stdout, stdout=handle, stderr=subprocess.DEVNULL)
        if p1.stdout:
            p1.stdout.close()
        try:
            p2.wait(timeout=timeout)
            p1.wait(timeout=timeout)
            return 0 if p2.returncode == 0 else p2.returncode
        except subprocess.TimeoutExpired:
            p1.kill()
            p2.kill()
            p1.wait()
            p2.wait()
            return 124
        finally:
            PROCESSES.discard(p1)
            PROCESSES.discard(p2)


def run_background(args: Sequence[str], *, cwd: Path | None = None, stdin_pipe: bool = False) -> subprocess.Popen[str]:
    return tracked_popen(
        args,
        cwd=cwd,
        stdin=subprocess.PIPE if stdin_pipe else None,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def path_for(runtime: Runtime, relative: str) -> Path:
    return runtime.workdir / relative


def load_state(runtime: Runtime) -> dict:
    path = path_for(runtime, "meta/state.json")
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def save_state(runtime: Runtime, state: dict) -> None:
    path = path_for(runtime, "meta/state.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    write_text(temp, json.dumps(state, indent=2) + "\n")
    os.replace(temp, path)


def state_init(runtime: Runtime) -> None:
    path = path_for(runtime, "meta/state.json")
    if not path.exists():
        write_text(path, "{}\n")
        LOGGER.info(f"State file initialized: {path}")


def state_mark(runtime: Runtime, phase: str, status: str, error: str | None = None) -> None:
    state = load_state(runtime)
    entry: dict = {"status": status, "ts": now_iso()}
    if status == "done":
        relative = PHASE_PRIMARY_OUTPUTS.get(phase)
        if relative:
            entry["primary_output"] = relative
            entry["primary_output_exists"] = path_for(runtime, relative).exists()
    if error:
        entry["error"] = error
    state[phase] = entry
    save_state(runtime, state)


def state_get_status(runtime: Runtime, phase: str) -> str:
    entry = load_state(runtime).get(phase)
    return entry.get("status", "pending") if isinstance(entry, dict) else "pending"


def state_output_intact(runtime: Runtime, phase: str, entry: dict) -> bool:
    """Distinguish a clean zero-finding phase from failed/incomplete/corrupted output."""
    relative = PHASE_PRIMARY_OUTPUTS.get(phase)
    if not relative:
        return True
    path = path_for(runtime, relative)
    if not path.exists():
        # A completed phase may legitimately have no primary output (no tool/wordlist or no findings).
        # Only trust that if completion was recorded while the file was absent.
        return entry.get("primary_output_exists") is False
    if not path.is_file():
        return False
    if relative.endswith(".json"):
        try:
            json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except (json.JSONDecodeError, OSError):
            return False
    return True


def state_should_skip(runtime: Runtime, phase: str) -> bool:
    if runtime.force:
        return False
    entry = load_state(runtime).get(phase)
    if not isinstance(entry, dict) or entry.get("status") != "done":
        return False
    return state_output_intact(runtime, phase, entry)


def state_print_summary(runtime: Runtime) -> None:
    phases = [
        "subdomains",
        "dns",
        "probe",
        "ports",
        "urls",
        "content",
        "js",
        "params",
        "vulns",
        "cloud",
        "secrets",
        "screenshots",
        "api",
        "github",
        "origins",
        "analyzer",
        "hypothesis",
        "chaining",
        "scoring",
        "decision",
        "reporting",
    ]
    print("\nRECON - Phase Status Summary")
    for phase in phases:
        status = state_get_status(runtime, phase)
        icon = {"done": "OK", "failed": "FAIL", "pending": "WAIT"}.get(status, "?")
        print(f"  {phase:<12} {icon:<4} {status}")
    print("")


def check_output(path: Path, tool_name: str) -> bool:
    if not file_nonempty(path):
        LOGGER.warn(f"{tool_name} produced no output")
        return False
    return True


def merge_text_files(paths: Iterable[Path], destination: Path, *, validator: Callable[[str], bool] | None = None) -> None:
    lines: list[str] = []
    for path in paths:
        if not path.exists():
            continue
        lines.extend(path.read_text(encoding="utf-8", errors="ignore").splitlines())
    cleaned = []
    for line in unique_lines(lines):
        if validator and not validator(line):
            continue
        cleaned.append(line)
    write_text(destination, ("\n".join(cleaned) + "\n") if cleaned else "")


def run_jobs_concurrently(
    jobs: Sequence[tuple[str, Callable[[], None]]],
    *,
    max_workers: int,
    phase_label: str = "",
) -> None:
    if not jobs:
        return
    workers = max(1, min(int(max_workers), len(jobs)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(func): name for name, func in jobs}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            try:
                future.result()
            except Exception as exc:
                prefix = f"{phase_label} " if phase_label else ""
                LOGGER.warn(f"{prefix}{name} failed: {exc}")


def parallel_map(
    func: Callable[[str], None],
    items: Sequence[str],
    *,
    max_workers: int,
) -> None:
    if not items:
        return
    workers = max(1, min(int(max_workers), len(items)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(func, items))




def ensure_phase_files(runtime: Runtime, relative_paths: Iterable[str]) -> None:
    for relative in relative_paths:
        path = path_for(runtime, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(exist_ok=True)



def init_workspace(runtime: Runtime) -> None:
    runtime.workdir = runtime.output_base / sanitize_target(runtime.target)
    LOGGER.info(f"Initializing workspace: {runtime.workdir}")
    for relative in [
        "meta",
        "01_subdomains/passive",
        "01_subdomains/active",
        "01_subdomains/fuzzing",
        "02_dns",
        "03_live_hosts",
        "04_ports",
        "05_urls/raw",
        "05_urls/categorized",
        "06_content",
        "07_js",
        "08_params",
        "09_vulns/sqlmap",
        "10_cloud",
        "11_secrets",
        "12_screenshots",
        "13_api",
        "14_github",
        "15_origins",
        "intelligence",
        "reports",
    ]:
        path_for(runtime, relative).mkdir(parents=True, exist_ok=True)
    log_file = path_for(runtime, "meta/execution.log")
    LOGGER.set_log_file(log_file)
    state_init(runtime)
    config_source = Path(runtime.args.config)
    if not config_source.is_absolute():
        config_source = (runtime.config.script_dir / runtime.args.config).resolve()
    if config_source.exists():
        shutil.copyfile(config_source, path_for(runtime, "meta/config_snapshot.yaml"))
    run_info = {
        "target": runtime.target,
        "mode": runtime.target_mode or "single",
        "start_time": now_iso(),
        "version": VERSION,
    }
    write_text(path_for(runtime, "meta/run_info.json"), json.dumps(run_info, indent=2))
    LOGGER.success(f"Workspace initialized: {runtime.workdir}")


def target_domain_candidates(runtime: Runtime) -> list[str]:
    if runtime.target_mode == "company":
        if runtime.company_domains:
            return runtime.company_domains
        return [runtime.target]
    return [runtime.target]


def expand_company_targets(runtime: Runtime) -> list[str]:
    if runtime.target_mode != "company":
        return []
    candidates: set[str] = set()
    if require_tool("amass"):
        code, output = run_capture(["amass", "intel", "-org", runtime.target], timeout=120)
        if code == 0:
            for line in output.splitlines():
                line = line.strip().lower()
                if "." in line and SUBDOMAIN_REGEX.match(line):
                    candidates.add(line)
    if not candidates:
        try:
            body = http_get(
                "https://crt.sh/?q=" + urllib.parse.quote(runtime.target) + "&output=json",
                timeout=20,
            )
            for entry in json.loads(body or "[]"):
                for name in str(entry.get("name_value", "")).splitlines():
                    cleaned = name.strip().lstrip("*.").lower()
                    if "." in cleaned and SUBDOMAIN_REGEX.match(cleaned):
                        candidates.add(".".join(cleaned.split(".")[-2:]))
        except Exception:
            pass
    runtime.company_domains = sorted(candidates)
    if runtime.company_domains:
        LOGGER.info(f"Company mode expanded to domains: {', '.join(runtime.company_domains[:10])}")
    else:
        LOGGER.warn("Company mode could not expand domains automatically; using the provided value directly.")
    return runtime.company_domains



def interactive_menu(runtime: Runtime) -> None:
    print("RECON - Target Selection")
    print("  1) Single Domain")
    print("  2) Wildcard")
    print("  3) Domain List")
    print("  4) Company OSINT")
    choice = input("Enter choice [1-4]: ").strip()
    if choice == "1":
        runtime.target_mode = "single"
        runtime.target = input("Enter domain: ").strip()
    elif choice == "2":
        runtime.target_mode = "wildcard"
        runtime.target = input("Enter wildcard domain (e.g. *.example.com): ").strip().lstrip("*.")
    elif choice == "3":
        runtime.target_mode = "list"
        runtime.target_list = input("Enter path to domain list: ").strip()
        if not Path(runtime.target_list).exists():
            LOGGER.error(f"File not found: {runtime.target_list}")
            raise SystemExit(1)
        first = first_n_lines(Path(runtime.target_list), 1).strip()
        runtime.target = first
    elif choice == "4":
        runtime.target_mode = "company"
        runtime.target = input("Enter company name: ").strip()
    else:
        LOGGER.error(f"Invalid choice: {choice}")
        raise SystemExit(1)

    print("\nRECON - Execution Mode")
    print("  1) Full Pipeline")
    print("  2) Custom")
    print("  3) Resume previous run")
    exec_choice = input("Enter choice [1-3]: ").strip()
    if exec_choice == "2":
        select_custom_phases(runtime)
    elif exec_choice == "3":
        runtime.resume = True
    elif exec_choice != "1":
        LOGGER.error("Invalid choice")
        raise SystemExit(1)


def select_custom_phases(runtime: Runtime) -> None:
    phases = [
        "subdomains",
        "dns",
        "probe",
        "ports",
        "urls",
        "content",
        "js",
        "params",
        "vulns",
        "cloud",
        "secrets",
        "screenshots",
        "api",
        "github",
        "origins",
    ]
    print("\nSelect phases to run, separated by spaces. Example: 1 2 5")
    for idx, phase in enumerate(phases, start=1):
        print(f"  {idx:2d}) {phase}")
    raw = input("Selection (or 'a' for all): ").strip().lower()
    if raw == "a":
        runtime.skip_phases.clear()
        return
    selected = {int(item) for item in raw.split() if item.isdigit()}
    runtime.skip_phases = {phase for idx, phase in enumerate(phases, start=1) if idx not in selected}


def check_previous_run(runtime: Runtime) -> None:
    target_dir = runtime.output_base / sanitize_target(runtime.target)
    state_file = target_dir / "meta/state.json"
    if target_dir.exists() and state_file.exists() and not runtime.resume and not runtime.force:
        answer = input(f"Previous run found for {runtime.target}. (R)esume / (O)verwrite / (C)ancel? [R/O/C]: ").strip().lower()
        if answer in {"o", "overwrite"}:
            runtime.force = True
        elif answer in {"c", "cancel"}:
            LOGGER.info("Cancelled.")
            raise SystemExit(0)
        else:
            runtime.resume = True


def run_phase(runtime: Runtime, phase_name: str, phase_func: Callable[[Runtime], bool]) -> bool:
    if phase_name in runtime.skip_phases:
        LOGGER.info(f"Skipping phase {phase_name} (--skip flag)")
        return True
    if runtime.only_phase and runtime.only_phase != phase_name:
        return True
    if state_should_skip(runtime, phase_name):
        LOGGER.info(f"Skipping phase {phase_name} (already completed)")
        return True

    runtime.current_phase = phase_name
    LOGGER.info("===========================================")
    LOGGER.info(f"Starting phase: {phase_name}")
    LOGGER.info("===========================================")
    start = time.time()
    for attempt in range(1, 4):
        try:
            if phase_func(runtime):
                state_mark(runtime, phase_name, "done")
                elapsed = int(time.time() - start)
                runtime.current_phase = ""
                LOGGER.success(f"Phase {phase_name} completed in {elapsed}s")
                notify(runtime, f"Phase {phase_name} done on {runtime.target} ({elapsed}s)")
                return True
        except Exception as exc:
            LOGGER.warn(f"Phase {phase_name} error: {exc}")
        if attempt < 3 and not runtime.shutdown_in_progress:
            LOGGER.warn(f"Phase {phase_name} attempt {attempt} failed. Retrying...")
            if SHUTDOWN_EVENT.wait(10):
                break
    if runtime.shutdown_in_progress:
        return False
    state_mark(runtime, phase_name, "failed", "Failed after 3 attempts")
    runtime.current_phase = ""
    LOGGER.error(f"Phase {phase_name} failed after 3 attempts. Skipping.")
    notify(runtime, f"Phase {phase_name} FAILED on {runtime.target}")
    return False


def parse_json_lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def subdomains_phase(runtime: Runtime) -> bool:
    out = path_for(runtime, "01_subdomains")
    passive = out / "passive"
    active = out / "active"
    fuzzing = out / "fuzzing"
    targets = target_domain_candidates(runtime)
    if runtime.target_mode == "company":
        expanded = expand_company_targets(runtime)
        if expanded:
            targets = expanded

    def run_target(domain: str) -> None:
        tasks: list[tuple[str, Callable[[], None]]] = []

        if require_tool("subfinder"):
            tasks.append(("subfinder", lambda: run_to_file(["subfinder", "-d", domain, "-all", "-recursive", "-silent"], passive / f"subfinder_{sanitize_target(domain)}.txt")))
        if require_tool("assetfinder"):
            tasks.append(("assetfinder", lambda: run_to_file(["assetfinder", "--subs-only", domain], passive / f"assetfinder_{sanitize_target(domain)}.txt")))
        if require_tool("amass"):
            tasks.append(("amass", lambda: run_to_file(["amass", "enum", "-passive", "-d", domain, "-o", str(passive / f"amass_{sanitize_target(domain)}.txt")], passive / f"amass_{sanitize_target(domain)}.txt", timeout=600, redirect_stdout=False)))
        if require_tool("findomain"):
            tasks.append(("findomain", lambda: run_to_file(["findomain", "-t", domain, "-u", str(passive / f"findomain_{sanitize_target(domain)}.txt")], passive / f"findomain_{sanitize_target(domain)}.txt", redirect_stdout=False)))
        chaos_key = runtime.api_key("chaos")
        if chaos_key and require_tool("chaos"):
            tasks.append(("chaos", lambda: run_to_file(["chaos", "-d", domain, "-o", str(passive / f"chaos_{sanitize_target(domain)}.txt"), "-key", chaos_key], passive / f"chaos_{sanitize_target(domain)}.txt", redirect_stdout=False)))
        github_token = runtime.api_key("github")
        if github_token and require_tool("github-subdomains"):
            tasks.append(("github-subdomains", lambda: run_to_file(["github-subdomains", "-d", domain, "-t", github_token, "-o", str(passive / f"github_{sanitize_target(domain)}.txt")], passive / f"github_{sanitize_target(domain)}.txt", redirect_stdout=False)))

        run_jobs_concurrently(tasks, max_workers=6, phase_label=f"subdomains:{domain}")

        try:
            body = http_get(f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json", timeout=30)
            names: set[str] = set()
            for row in json.loads(body or "[]"):
                for name in str(row.get("name_value", "")).splitlines():
                    cleaned = name.replace("*.", "").strip().lower()
                    if cleaned.endswith(f".{domain}") or cleaned == domain:
                        names.add(cleaned)
            write_text(passive / f"crtsh_{sanitize_target(domain)}.txt", ("\n".join(sorted(names)) + "\n") if names else "")
            check_output(passive / f"crtsh_{sanitize_target(domain)}.txt", "crt.sh")
        except Exception:
            LOGGER.warn("crt.sh query failed")

        api_tasks: list[tuple[str, Callable[[], None]]] = []
        securitytrails_key = runtime.api_key("securitytrails")
        if securitytrails_key:
            api_tasks.append(
                (
                    "securitytrails",
                    lambda: write_text(
                        passive / f"securitytrails_{sanitize_target(domain)}.txt",
                        (
                            "\n".join(
                                f"{sub}.{domain}"
                                for sub in json.loads(
                                    http_get(
                                        f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
                                        headers={"apikey": securitytrails_key},
                                        timeout=30,
                                    )
                                    or "{}"
                                ).get("subdomains", [])
                            )
                            + "\n"
                        ),
                    ),
                )
            )
        else:
            LOGGER.info("Skipping securitytrails: no API key configured")

        vt_key = runtime.api_key("virustotal")
        if vt_key:
            api_tasks.append(
                (
                    "virustotal",
                    lambda: write_text(
                        passive / f"virustotal_{sanitize_target(domain)}.txt",
                        (
                            "\n".join(
                                item.get("id", "")
                                for item in json.loads(
                                    http_get(
                                        f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40",
                                        headers={"x-apikey": vt_key},
                                        timeout=30,
                                    )
                                    or "{}"
                                ).get("data", [])
                            )
                            + "\n"
                        ),
                    ),
                )
            )
        else:
            LOGGER.info("Skipping virustotal: no API key configured")

        otx_key = runtime.api_key("otx")
        if otx_key:
            api_tasks.append(
                (
                    "otx",
                    lambda: write_text(
                        passive / f"otx_{sanitize_target(domain)}.txt",
                        (
                            "\n".join(
                                row.get("hostname", "")
                                for row in json.loads(
                                    http_get(
                                        f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                                        headers={"X-OTX-API-KEY": otx_key},
                                        timeout=30,
                                    )
                                    or "{}"
                                ).get("passive_dns", [])
                            )
                            + "\n"
                        ),
                    ),
                )
            )
        else:
            LOGGER.info("Skipping otx: no API key configured")

        urlscan_key = runtime.api_key("urlscan")
        if urlscan_key:
            api_tasks.append(
                (
                    "urlscan",
                    lambda: write_text(
                        passive / f"urlscan_{sanitize_target(domain)}.txt",
                        (
                            "\n".join(
                                row.get("page", {}).get("domain", "")
                                for row in json.loads(
                                    http_get(
                                        f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=200",
                                        headers={"API-Key": urlscan_key},
                                        timeout=30,
                                    )
                                    or "{}"
                                ).get("results", [])
                            )
                            + "\n"
                        ),
                    ),
                )
            )
        else:
            LOGGER.info("Skipping urlscan: no API key configured")

        run_jobs_concurrently(api_tasks, max_workers=4, phase_label=f"osint:{domain}")
        for label in ("securitytrails", "virustotal", "otx", "urlscan"):
            output_path = passive / f"{label}_{sanitize_target(domain)}.txt"
            if output_path.exists():
                check_output(output_path, label)

        if require_tool("puredns"):
            wordlist = runtime.wordlist("dns_best")
            resolvers = runtime.wordlist("resolvers")
            if wordlist.exists() and resolvers.exists():
                run_to_file(
                    ["puredns", "bruteforce", str(wordlist), domain, "-r", str(resolvers), "-w", str(active / f"puredns_{sanitize_target(domain)}.txt")],
                    active / f"puredns_{sanitize_target(domain)}.txt",
                    timeout=600,
                    redirect_stdout=False,
                )
            else:
                LOGGER.warn("Skipping puredns: wordlist or resolvers missing")

        if require_tool("dnsx"):
            wordlist = runtime.wordlist("dns_bruteforce")
            if wordlist.exists():
                run_to_file(
                    ["dnsx", "-silent", "-d", domain, "-w", str(wordlist), "-o", str(active / f"dnsx_brute_{sanitize_target(domain)}.txt")],
                    active / f"dnsx_brute_{sanitize_target(domain)}.txt",
                    redirect_stdout=False,
                )
            else:
                LOGGER.warn("Skipping dnsx bruteforce: wordlist missing")

        if require_tool("ffuf"):
            wordlist = runtime.wordlist("dns_bruteforce")
            if wordlist.exists():
                json_file = fuzzing / f"ffuf_subdomains_{sanitize_target(domain)}.json"
                run_to_file(
                    [
                        "ffuf",
                        "-u",
                        f"https://FUZZ.{domain}",
                        "-w",
                        str(wordlist),
                        "-mc",
                        "200,301,302,307",
                        "-t",
                        "200",
                        "-silent",
                        "-o",
                        str(json_file),
                        "-of",
                        "json",
                    ],
                    json_file,
                    redirect_stdout=False,
                )
                if json_file.exists():
                    try:
                        data = json.loads(json_file.read_text(encoding="utf-8", errors="ignore") or "{}")
                        hosts = sorted({row.get("host", "") for row in data.get("results", []) if row.get("host")})
                        write_text(fuzzing / f"ffuf_subdomains_{sanitize_target(domain)}.txt", ("\n".join(hosts) + "\n") if hosts else "")
                    except json.JSONDecodeError:
                        pass

    for domain in targets:
        run_target(domain)

    merge_text_files(
        list(passive.glob("*.txt")) + list(active.glob("*.txt")) + list(fuzzing.glob("*.txt")),
        out / "all_subdomains.txt",
        validator=lambda line: bool(SUBDOMAIN_REGEX.match(line.strip())),
    )
    LOGGER.success(f"Total unique subdomains: {count_lines(out / 'all_subdomains.txt')}")
    return True


def extract_ip_addresses(text: str) -> list[str]:
    """Extract distinct IP addresses from dnsx output (e.g. 'host [1.2.3.4]' or '-resp-only')."""
    ips: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        for token in re.split(r"[\s,]+", line):
            candidate = token.strip("[]()\"',")
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            value = str(address)
            if value not in seen:
                seen.add(value)
                ips.append(value)
    return ips


def is_ptr_input(value: str) -> bool:
    """Check whether a line is valid input for 'dnsx -ptr' (CIDR, IP, or ASN)."""
    candidate = value.strip()
    if re.fullmatch(r"AS\d+", candidate, re.I):
        return True
    try:
        ipaddress.ip_network(candidate, strict=False)
        return True
    except ValueError:
        return False


def dns_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "01_subdomains/all_subdomains.txt")
    out = path_for(runtime, "02_dns")
    if not file_nonempty(inp):
        LOGGER.warn("No subdomains found. Skipping DNS resolution.")
        return True
    if require_tool("dnsx"):
        # -a -resp produces "host [ip]" lines so reverse-DNS tools receive real IP addresses.
        run_to_file(["dnsx", "-l", str(inp), "-o", str(out / "resolved.txt"), "-silent", "-a", "-resp", "-retry", "3", "-threads", "200"], out / "resolved.txt", redirect_stdout=False)
        check_output(out / "resolved.txt", "dnsx")
    if require_tool("asnmap"):
        run_to_file(["asnmap", "-d", runtime.target, "-silent"], out / "asn_mapping.txt")
        if file_nonempty(out / "asn_mapping.txt") and require_tool("dnsx"):
            lines = [line.strip() for line in read_text(out / "asn_mapping.txt").splitlines() if is_ptr_input(line)]
            if lines:
                ptr_path = out / "ptr_records.txt"
                ptr_path.parent.mkdir(parents=True, exist_ok=True)

                lock = threading.Lock()

                def ptr_job(cidr: str) -> None:
                    code, output = run_capture(["dnsx", "-silent", "-resp-only", "-ptr"], input_text=f"{cidr}\n", timeout=30)
                    if code == 0 and output:
                        with lock:
                            append_text(ptr_path, output)

                write_text(ptr_path, "")
                parallel_map(ptr_job, lines, max_workers=min(10, len(lines) or 1))
                unique_file(ptr_path)
    if require_tool("hakrevdns"):
        # hakrevdns accepts IP addresses (or CIDRs), not hostnames.
        ips = extract_ip_addresses(read_text(out / "resolved.txt"))
        if ips:
            # -d is a boolean flag meaning "output only domains", not a target domain.
            code, output = run_capture(["hakrevdns", "-d", "-t", "200"], input_text="\n".join(ips) + "\n", timeout=120)
            if output:
                append_text(out / "ptr_records.txt", output)
                unique_file(out / "ptr_records.txt")
    LOGGER.success("DNS resolution phase complete")
    return True


def probe_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "01_subdomains/all_subdomains.txt")
    out = path_for(runtime, "03_live_hosts")
    if not file_nonempty(inp):
        LOGGER.warn("No subdomains found. Skipping probe.")
        return True
    if not require_tool("httpx"):
        LOGGER.error("httpx is required for probing. Skipping.")
        return False
    cmd = [
        "httpx",
        "-l",
        str(inp),
        "-title",
        "-tech-detect",
        "-status-code",
        "-content-length",
        "-web-server",
        "-follow-redirects",
        "-threads",
        str(runtime.perf("httpx_threads", 200)),
        "-o",
        str(out / "live_detailed.txt"),
        "-silent",
    ]
    if runtime.burp_enabled:
        cmd.extend(["-http-proxy", runtime.burp_proxy])
    run_to_file(cmd, out / "live_detailed.txt", redirect_stdout=False)
    detailed = read_text(out / "live_detailed.txt")
    live = sorted({match.group(0) for match in URL_REGEX.finditer(detailed)})
    write_text(out / "live.txt", ("\n".join(live) + "\n") if live else "")
    LOGGER.success(f"Live hosts: {len(live)}")
    if runtime.burp_auto_scan and file_nonempty(out / "live.txt"):
        burp_send_to_scanner(runtime, out / "live.txt")
    return True


def ports_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "03_live_hosts/live.txt")
    out = path_for(runtime, "04_ports")
    if not file_nonempty(inp):
        LOGGER.warn("No live hosts found. Skipping port scan.")
        return True
    if require_tool("naabu"):
        run_to_file(
            ["naabu", "-l", str(inp), "-p", "-", "-rate", str(runtime.perf("naabu_rate", 2000)), "-o", str(out / "naabu_ports.txt"), "-silent"],
            out / "naabu_ports.txt",
            redirect_stdout=False,
        )
        check_output(out / "naabu_ports.txt", "naabu")
    if require_tool("nmap") and file_nonempty(out / "naabu_ports.txt"):
        tmp = temp_file_path("recon_ips_")
        try:
            tmp.write_text("\n".join(sorted({line.split(":")[0] for line in read_text(out / "naabu_ports.txt").splitlines() if ":" in line})) + "\n", encoding="utf-8")
            run_to_file(["nmap", "-iL", str(tmp), "-T4", "-Pn", "-sV", "-oN", str(out / "nmap_services.txt")], out / "nmap_services.txt", timeout=1800, redirect_stdout=False)
        finally:
            tmp.unlink(missing_ok=True)
    LOGGER.success("Port scanning phase complete")
    return True


def urls_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "03_live_hosts/live.txt")
    out = path_for(runtime, "05_urls")
    raw = out / "raw"
    cat = out / "categorized"
    if not file_nonempty(inp):
        LOGGER.warn("No live hosts found. Skipping URL collection.")
        return True
    live_urls = [line.strip() for line in read_text(inp).splitlines() if line.strip()]

    jobs: list[tuple[str, Callable[[], None]]] = []
    if require_tool("waybackurls"):
        jobs.append(
            (
                "waybackurls",
                lambda: write_text(
                    raw / "waybackurls.txt",
                    run_capture(["waybackurls"], input_text="\n".join(live_urls) + "\n", timeout=900)[1],
                ),
            )
        )
    if require_tool("waymore"):
        jobs.append(
            (
                "waymore",
                lambda: run_to_file(
                    ["waymore", "-i", str(inp), "-mode", "U", "-l", "1000", "-from", "2020", "-oU", str(raw / "waymore.txt")],
                    raw / "waymore.txt",
                    timeout=900,
                    redirect_stdout=False,
                ),
            )
        )
    if require_tool("gau"):
        jobs.append(
            (
                "gau",
                lambda: write_text(
                    raw / "gau.txt",
                    run_capture(
                        ["gau", "--threads", str(runtime.perf("gau_threads", 200)), "--providers", "wayback,commoncrawl,otx,urlscan"],
                        input_text="\n".join(live_urls) + "\n",
                        timeout=900,
                    )[1],
                ),
            )
        )
    if require_tool("hakrawler"):
        jobs.append(
            (
                "hakrawler",
                lambda: write_text(
                    raw / "hakrawler.txt",
                    run_capture(["hakrawler", "-subs", "-u", "-insecure"], input_text="\n".join(live_urls) + "\n", timeout=900)[1],
                ),
            )
        )
    if require_tool("katana"):
        jobs.append(
            (
                "katana",
                lambda: run_to_file(
                    [
                        "katana",
                        "-l",
                        str(inp),
                        "-jc",
                        "-kf",
                        "all",
                        "-d",
                        str(runtime.perf("katana_depth", 5)),
                        "-concurrency",
                        str(runtime.perf("katana_concurrency", 50)),
                        "-headless",
                        "-fx",
                        "-aff",
                        "-fs",
                        "rdn",
                        "-f",
                        "url",
                        "-silent",
                    ],
                    raw / "katana.txt",
                    timeout=1800,
                ),
            )
        )
    if require_tool("gospider"):
        def gospider_job() -> None:
            temp_dir = Path(tempfile.mkdtemp(prefix="gospider_"))
            try:
                run_to_file(
                    ["gospider", "-S", str(inp), "-t", "20", "-d", "3", "--js", "--sitemap", "--robots", "-o", str(temp_dir)],
                    raw / "gospider_runner.log",
                    timeout=1800,
                )
                lines: list[str] = []
                for file_path in temp_dir.rglob("*"):
                    if file_path.is_file():
                        lines.extend(URL_REGEX.findall(read_text(file_path)))
                write_text(raw / "gospider.txt", ("\n".join(sorted(set(lines))) + "\n") if lines else "")
            finally:
                shutil.rmtree(temp_dir, ignore_errors=True)

        jobs.append(("gospider", gospider_job))

    run_jobs_concurrently(jobs, max_workers=runtime.perf("url_collect_workers", 3), phase_label="urls")
    merge_text_files(raw.glob("*.txt"), out / "all_urls.txt", validator=lambda line: line.startswith("http://") or line.startswith("https://"))
    LOGGER.info(f"Total URLs collected: {count_lines(out / 'all_urls.txt')}")

    all_urls = read_text(out / "all_urls.txt").splitlines()
    categories = {
        "js_urls.txt": lambda u: re.search(r"\.js(\?|$)", u, re.I),
        "php_urls.txt": lambda u: re.search(r"\.php(\?|$)", u, re.I),
        "asp_urls.txt": lambda u: re.search(r"\.(asp|aspx)(\?|$)", u, re.I),
        "jsp_urls.txt": lambda u: re.search(r"\.(jsp|jspx)(\?|$)", u, re.I),
        "api_endpoints.txt": lambda u: re.search(r"\.(json|xml|graphql|gql)(\?|$)", u, re.I),
        "login_flows.txt": lambda u: re.search(r"login|signin|auth|oauth|reset|password", u, re.I),
        "upload_endpoints.txt": lambda u: re.search(r"upload|file|download|image|media", u, re.I),
        "admin_panels.txt": lambda u: re.search(r"admin|dashboard|internal|manage", u, re.I),
        "sensitive_files.txt": lambda u: re.search(r"\.(env|bak|config|sql|log)(\?|$)", u, re.I),
        "backend_files.txt": lambda u: re.search(r"\.(php|asp|aspx|jsp|cfm|cgi)(\?|$)", u, re.I),
        "idor_candidates.txt": lambda u: re.search(r"=[0-9]{2,}", u),
        "interesting_endpoints.txt": lambda u: re.search(r"admin|login|signup|redirect|callback|auth|dev|test|beta|debug|staging|url=|r=|u=|goto=|return=|dest=", u, re.I),
        "cloud_leaks.txt": lambda u: re.search(r"aws|s3|bucket|gcp|azure|vault|token|apikey|secret", u, re.I),
        "param_urls.txt": lambda u: "=" in u,
    }
    for filename, matcher in categories.items():
        write_text(cat / filename, ("\n".join(sorted({u for u in all_urls if matcher(u)})) + "\n") if all_urls else "")
    extra_sensitive = [
        u for u in all_urls
        if re.search(r"\.xls|\.xlsx|\.csv|\.sql|\.db|\.bak|\.backup|\.old|\.tar\.gz|\.tgz|\.zip|\.7z|\.rar|\.pdf|\.doc|\.docx|\.pptx|\.txt|\.log|\.ini|\.conf|\.config|\.env|\.json|\.xml|\.yml|\.yaml|\.pem|\.key|\.crt|\.ssh|\.git|\.htaccess|\.htpasswd|\.php|\.swp|\.swo|\.dump|\.dmp", u, re.I)
    ]
    append_text(cat / "sensitive_files.txt", ("\n".join(extra_sensitive) + "\n") if extra_sensitive else "")
    unique_file(cat / "sensitive_files.txt")
    if tool_exists("qsreplace"):
        code, output = run_capture(["qsreplace", "FUZZ"], input_text="\n".join([u for u in all_urls if "=" in u]) + "\n", timeout=120)
        append_text(path_for(runtime, "08_params/all_params.txt"), output)
        unique_file(path_for(runtime, "08_params/all_params.txt"))
    if require_tool("httpx"):
        run_to_file(["httpx", "-l", str(out / "all_urls.txt"), "-status-code", "-content-length", "-silent", "-threads", "200"], out / "live_urls.txt", timeout=1800)
    LOGGER.success("URL collection and categorization complete")
    return True


def content_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "03_live_hosts/live.txt")
    out = path_for(runtime, "06_content")
    if not file_nonempty(inp):
        LOGGER.warn("No live hosts found. Skipping content discovery.")
        return True
    urls = [line.strip() for line in read_text(inp).splitlines() if line.strip()]
    proxy_args = ["-x", runtime.burp_proxy] if runtime.burp_enabled else []
    common_wordlist = runtime.wordlist("web_common")
    file_wordlist = runtime.wordlist("web_raft_large_files")
    dir_wordlist = runtime.wordlist("web_raft_large_dirs")
    bypass_headers = runtime.wordlist("bypass_403_headers")

    if require_tool("ffuf") and common_wordlist.exists():
        temp_dir = Path(tempfile.mkdtemp(prefix="recon_ffuf_"))
        try:
            def ffuf_job(url: str) -> None:
                short = hashlib.md5(url.encode()).hexdigest()[:8]
                json_path = temp_dir / f"ffuf_{short}.json"
                run_to_file(
                    ["ffuf", "-u", f"{url.rstrip('/')}/FUZZ", "-w", str(common_wordlist), "-t", str(runtime.perf("ffuf_threads", 200)), "-mc", "200,201,301,302,307,308,401,403", "-ac", *proxy_args, "-o", str(json_path), "-of", "json", "-s"],
                    json_path,
                    timeout=1800,
                    redirect_stdout=False,
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(20, len(urls) or 1)) as pool:
                list(pool.map(ffuf_job, urls))
            ffuf_urls: set[str] = set()
            all_json_chunks: list[str] = []
            for file_path in temp_dir.glob("ffuf_*.json"):
                content = read_text(file_path)
                all_json_chunks.append(content)
                try:
                    parsed = json.loads(content or "{}")
                    ffuf_urls.update(row.get("url", "") for row in parsed.get("results", []) if row.get("url"))
                except json.JSONDecodeError:
                    continue
            write_text(out / "ffuf_dirs.txt", ("\n".join(sorted(ffuf_urls)) + "\n") if ffuf_urls else "")
            write_text(out / "ffuf_dirs.json", "\n".join(all_json_chunks))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        if file_wordlist.exists():
            for url in urls[:20]:
                code, output = run_capture(
                    ["ffuf", "-u", f"{url.rstrip('/')}/FUZZ", "-w", str(file_wordlist), "-e", ".php,.html,.asp,.aspx,.js,.json,.xml,.config,.bak,.old,.backup,.zip,.rar", "-t", "200", "-mc", "200,301,302,401,403", "-ac", "-s", *proxy_args],
                    timeout=1200,
                )
                append_text(out / "ffuf_dirs.txt", output)
            unique_file(out / "ffuf_dirs.txt")
        live_detailed = read_text(path_for(runtime, "03_live_hosts/live_detailed.txt"))
        if " 403 " in live_detailed and bypass_headers.exists():
            candidates = URL_REGEX.findall("\n".join([line for line in live_detailed.splitlines() if " 403 " in line]))[:20]
            for url in candidates:
                code, output = run_capture(["ffuf", "-u", url, "-w", str(bypass_headers), "-H", "FUZZ", "-mc", "200,301,302", "-s"], timeout=600)
                append_text(out / "ffuf_dirs.txt", output)

    if require_tool("feroxbuster") and dir_wordlist.exists():
        lock = threading.Lock()

        def ferox_job(url: str) -> None:
            _code, output = run_capture(
                ["feroxbuster", "-u", url, "-w", str(dir_wordlist), "-t", "300", "-k", "-d", "3", "-e", "-x", "php,html,json,js,log,txt,bak,old,zip,tar,gz", "--quiet"],
                timeout=1200,
            )
            if output:
                with lock:
                    append_text(out / "feroxbuster.txt", output)

        parallel_map(ferox_job, urls[:10], max_workers=runtime.perf("content_workers", 4))
    if require_tool("gobuster") and common_wordlist.exists():
        lock = threading.Lock()

        def gobuster_job(url: str) -> None:
            _code, output = run_capture(["gobuster", "dir", "-u", url, "-w", str(common_wordlist), "-k", "-q"], timeout=900)
            if output:
                with lock:
                    append_text(out / "gobuster.txt", output)

        parallel_map(gobuster_job, urls[:10], max_workers=runtime.perf("content_workers", 4))
    dirsearch_cmd = shutil.which("dirsearch")
    dirsearch_py = Path.home() / "tools/dirsearch/dirsearch.py"
    if dirsearch_cmd or dirsearch_py.exists():
        base_cmd = [dirsearch_cmd] if dirsearch_cmd else ["python3", str(dirsearch_py)]
        lock = threading.Lock()

        def dirsearch_job(url: str) -> None:
            _code, output = run_capture(
                base_cmd
                + [
                    "-u",
                    url,
                    "-i",
                    "200,204,301,302,307,308,401,403",
                    "--exclude-status=404",
                    "--full-url",
                    "-e",
                    "php,asp,aspx,jsp,json,xml,txt,log,ini,cfg,config,conf,bak,old,backup,zip,tar,gz,swp",
                    "-t",
                    "80",
                    "--random-agent",
                    "-q",
                ],
                timeout=1800,
            )
            if output:
                with lock:
                    append_text(out / "dirsearch.txt", output)

        parallel_map(dirsearch_job, urls[:10], max_workers=runtime.perf("content_workers", 4))
    if require_tool("ffuf"):
        dns_wordlist = runtime.wordlist("dns_bruteforce")
        if dns_wordlist.exists():
            code, output = run_capture(["ffuf", "-u", f"https://{runtime.target}", "-w", str(dns_wordlist), "-H", f"Host: FUZZ.{runtime.target}", "-mc", "200,301,302,307", "-t", "200", "-s"], timeout=900)
            write_text(out / "vhosts.txt", output)
    bfac_py = Path.home() / "tools/bfac/bfac.py"
    if bfac_py.exists():
        for url in urls[:20]:
            code, output = run_capture(["python3", str(bfac_py), "--url", url, "--detection-technique", "all", "--level", "3", "--exclude-status-codes", "404,500"], timeout=900)
            append_text(out / "backup_files.txt", output)
    LOGGER.success("Content discovery phase complete")
    return True


def js_phase(runtime: Runtime) -> bool:
    js_urls_path = path_for(runtime, "05_urls/categorized/js_urls.txt")
    out = path_for(runtime, "07_js")
    js_urls_path.parent.mkdir(parents=True, exist_ok=True)
    js_urls_path.touch(exist_ok=True)
    if require_tool("subjs") and file_nonempty(path_for(runtime, "03_live_hosts/live.txt")):
        code, output = run_capture(["subjs"], input_text=read_text(path_for(runtime, "03_live_hosts/live.txt")), timeout=900)
        write_text(out / "subjs_output.txt", output)
        append_text(js_urls_path, output)
        unique_file(js_urls_path)
    if tool_exists("mantra") and file_nonempty(js_urls_path):
        code, output = run_capture(["mantra"], input_text=read_text(js_urls_path), timeout=1800)
        write_text(out / "mantra_output.txt", output)
    if not file_nonempty(js_urls_path):
        LOGGER.warn("No JS URLs found. Skipping JS content analysis.")
        ensure_phase_files(runtime, ["07_js/js_urls.txt", "07_js/extracted_endpoints.txt", "07_js/extracted_secrets.txt"])
        return True
    shutil.copyfile(js_urls_path, out / "js_urls.txt")
    js_urls = [line.strip() for line in read_text(js_urls_path).splitlines() if line.strip()]
    endpoints: set[str] = set()
    secrets: set[str] = set()
    dump_chunks: list[str] = []
    secret_re = re.compile(
        r"(AKIA[0-9A-Z]{16}|api[_-]?key[\"' ]*[:=][\"' ]*[a-zA-Z0-9_-]{10,}|token[\"' ]*[:=][\"' ]*[a-zA-Z0-9_-]{10,}|secret[\"' ]*[:=][\"' ]*[a-zA-Z0-9_-]{10,}|password[\"' ]*[:=][\"' ]*[a-zA-Z0-9_-]{8,}|bearer [a-zA-Z0-9_-]{20,})",
        re.I,
    )
    def fetch_and_extract(js_url: str) -> tuple[str, set[str], set[str]] | None:
        try:
            content = http_get(js_url, timeout=10)
        except Exception:
            return None
        if not content:
            return None
        found_endpoints = set(URL_REGEX.findall(content))
        found_secrets = {match.group(0) for match in secret_re.finditer(content)}
        return (f"// === {js_url} ===\n{content}\n", found_endpoints, found_secrets)

    workers = max(1, min(runtime.perf("js_fetch_workers", 20), len(js_urls)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(fetch_and_extract, url) for url in js_urls]
        for future in concurrent.futures.as_completed(futures):
            try:
                result = future.result()
            except Exception:
                continue
            if not result:
                continue
            chunk, found_endpoints, found_secrets = result
            dump_chunks.append(chunk)
            endpoints.update(found_endpoints)
            secrets.update(found_secrets)
    write_text(out / "js_content_dump.txt", "".join(dump_chunks))
    write_text(out / "extracted_endpoints.txt", ("\n".join(sorted(endpoints)) + "\n") if endpoints else "")
    write_text(out / "extracted_secrets.txt", ("\n".join(sorted(secrets)) + "\n") if secrets else "")
    LOGGER.info(f"JS files analyzed: {len(dump_chunks)}")
    LOGGER.info(f"Endpoints extracted: {len(endpoints)}")
    LOGGER.info(f"Potential secrets: {len(secrets)}")
    return True


def params_phase(runtime: Runtime) -> bool:
    out = path_for(runtime, "08_params")
    ensure_phase_files(runtime, ["08_params/all_params.txt"])
    php_urls = path_for(runtime, "05_urls/categorized/php_urls.txt")
    if require_tool("arjun") and file_nonempty(php_urls):
        run_to_file(["arjun", "-i", str(php_urls), "--threads", "50", "-o", str(out / "arjun.json")], out / "arjun.json", timeout=1800, redirect_stdout=False)
        try:
            data = json.loads(read_text(out / "arjun.json") or "[]")
            if isinstance(data, dict):
                rows = [
                    {"url": url, "params": info.get("params") or [] if isinstance(info, dict) else []}
                    for url, info in data.items()
                ]
            else:
                rows = [row for row in data if isinstance(row, dict)]
            generated = []
            for row in rows:
                params = row.get("params") or []
                if params and row.get("url"):
                    generated.append(row["url"] + "?" + "&".join(f"{param}=FUZZ" for param in params))
            append_text(out / "all_params.txt", ("\n".join(generated) + "\n") if generated else "")
        except (json.JSONDecodeError, TypeError, AttributeError):
            pass
    if require_tool("paramspider"):
        run_to_file(["paramspider", "-d", runtime.target, "--output", str(out / "paramspider.txt")], out / "paramspider.txt", timeout=1800, redirect_stdout=False)
        append_text(out / "all_params.txt", read_text(out / "paramspider.txt"))
    if require_tool("ffuf") and runtime.wordlist("web_params").exists() and file_nonempty(path_for(runtime, "03_live_hosts/live.txt")):
        for url in read_text(path_for(runtime, "03_live_hosts/live.txt")).splitlines()[:20]:
            code, output = run_capture(["ffuf", "-u", f"{url}?FUZZ=value", "-w", str(runtime.wordlist("web_params")), "-mc", "200", "-ac", "-s"], timeout=900)
            append_text(out / "all_params.txt", output)
    unique_file(out / "all_params.txt")
    LOGGER.info(f"Parameters discovered: {count_lines(out / 'all_params.txt')}")
    return True


def vulns_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "03_live_hosts/live.txt")
    out = path_for(runtime, "09_vulns")
    if not file_nonempty(inp):
        LOGGER.warn("No live hosts found. Skipping vulnerability scanning.")
        return True
    background: list[subprocess.Popen[str]] = []
    if require_tool("nuclei"):
        tags = ["misconfig", "exposure", "cve"]
        detailed = read_text(path_for(runtime, "03_live_hosts/live_detailed.txt")).lower()
        all_urls = read_text(path_for(runtime, "05_urls/all_urls.txt")).lower()
        if "wordpress" in detailed:
            tags.append("wordpress")
        if file_nonempty(path_for(runtime, "05_urls/categorized/api_endpoints.txt")):
            tags.append("api")
        if file_nonempty(path_for(runtime, "05_urls/categorized/login_flows.txt")):
            tags.extend(["auth", "default-login"])
        if file_nonempty(path_for(runtime, "05_urls/categorized/upload_endpoints.txt")):
            tags.extend(["file-upload", "rce"])
        if "graphql" in all_urls:
            tags.append("graphql")
        LOGGER.info(f"Nuclei tags selected: {','.join(tags)}")
        run_to_file(
            [
                "nuclei",
                "-l",
                str(inp),
                "-tags",
                ",".join(tags),
                "-severity",
                "info,low,medium,high,critical",
                "-rate-limit",
                str(runtime.perf("nuclei_rate", 150)),
                "-bulk-size",
                "50",
                "-concurrency",
                "25",
                "-o",
                str(out / "nuclei_all.txt"),
                "-jsonl",
                "-output",
                str(out / "nuclei_all.json"),
                "-silent",
            ],
            out / "nuclei_all.txt",
            timeout=3600,
            redirect_stdout=False,
        )
        rows = parse_json_lines(out / "nuclei_all.json")
        for severity in ["critical", "high", "medium", "low", "info"]:
            sev_rows = [row for row in rows if row.get("info", {}).get("severity") == severity]
            write_text(out / f"nuclei_{severity}.json", "\n".join(json.dumps(row) for row in sev_rows) + ("\n" if sev_rows else ""))
            lines = [f"{row.get('matched-at') or row.get('matched_at', '')} [{severity}] {row.get('info', {}).get('name', '')}" for row in sev_rows]
            write_text(out / f"nuclei_{severity}.txt", ("\n".join(lines) + "\n") if lines else "")
        if file_nonempty(out / "nuclei_critical.txt"):
            notify(runtime, f"{count_lines(out / 'nuclei_critical.txt')} CRITICAL nuclei findings on {runtime.target}")
    if require_tool("nuclei") and file_nonempty(path_for(runtime, "01_subdomains/all_subdomains.txt")):
        templates = Path.home() / "nuclei-templates/http/takeovers"
        run_to_file(["nuclei", "-l", str(path_for(runtime, "01_subdomains/all_subdomains.txt")), "-t", str(templates), "-o", str(out / "takeovers_nuclei.txt"), "-silent"], out / "takeovers_nuclei.txt", timeout=1800, redirect_stdout=False)
    if require_tool("subjack") and file_nonempty(path_for(runtime, "01_subdomains/all_subdomains.txt")):
        run_to_file(["subjack", "-w", str(path_for(runtime, "01_subdomains/all_subdomains.txt")), "-t", "100", "-timeout", "30", "-o", str(out / "takeovers_subjack.txt"), "-ssl"], out / "takeovers_subjack.txt", timeout=1800, redirect_stdout=False)
    if require_tool("dalfox") and file_nonempty(path_for(runtime, "05_urls/categorized/param_urls.txt")):
        proc = run_background(["dalfox", "pipe", "--skip-bav", "--no-spinner", "-o", str(out / "dalfox_xss.txt")], stdin_pipe=True)
        try:
            if proc.stdin:
                proc.stdin.write(read_text(path_for(runtime, "05_urls/categorized/param_urls.txt")))
        except Exception:
            pass
        finally:
            if proc.stdin:
                proc.stdin.close()
        background.append(proc)
    sqlmap_py = Path.home() / "tools/sqlmap/sqlmap.py"
    if sqlmap_py.exists() and file_nonempty(path_for(runtime, "05_urls/categorized/php_urls.txt")):
        urls = [line for line in read_text(path_for(runtime, "05_urls/categorized/php_urls.txt")).splitlines() if "=" in line][:20]
        for url in urls:
            background.append(
                run_background(
                    [
                        "python3",
                        str(sqlmap_py),
                        "-u",
                        url,
                        "--dbs",
                        "--banner",
                        "--batch",
                        "--random-agent",
                        f"--output-dir={out / 'sqlmap'}",
                        "-q",
                    ]
                )
            )
    if background:
        deadline = time.time() + 3600
        for proc in background:
            try:
                proc.wait(timeout=max(0, deadline - time.time()))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            finally:
                PROCESSES.discard(proc)
    ensure_phase_files(
        runtime,
        [
            "09_vulns/nuclei_all.txt",
            "09_vulns/nuclei_critical.txt",
            "09_vulns/nuclei_high.txt",
            "09_vulns/nuclei_medium.txt",
            "09_vulns/nuclei_low.txt",
            "09_vulns/nuclei_info.txt",
            "09_vulns/takeovers_nuclei.txt",
            "09_vulns/takeovers_subjack.txt",
            "09_vulns/dalfox_xss.txt",
        ],
    )
    LOGGER.success("Vulnerability scanning phase complete")
    return True


_S3_ERROR_CODE_RE = re.compile(r"<Code>\s*([^<\s]+)\s*</Code>", re.I)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def s3_response_signature(headers, body: str) -> bool:
    lowered = {str(k).lower(): str(v).lower() for k, v in headers.items()}
    if lowered.get("server") == "amazonaws3":
        return True
    if any(key in lowered for key in ("x-amz-request-id", "x-amz-id-2", "x-amz-bucket-region")):
        return True
    return "<RequestId>" in body and "<HostId>" in body


def classify_s3_bucket(bucket: str, *, opener: urllib.request.OpenerDirector | None = None) -> str | None:
    """Classify an S3 bucket from status code, S3 headers and XML error codes.

    Returns 'public', 'exists_private', 'region_redirect', 'nonexistent', or None.
    A bare HTTP 403/301 is never treated as proof that a bucket exists.
    """
    request = urllib.request.Request(f"https://{bucket}.s3.amazonaws.com/", method="GET")
    active_opener = opener or urllib.request.build_opener(_NoRedirectHandler())
    try:
        response = active_opener.open(request, timeout=10)
    except urllib.error.HTTPError as exc:
        response = exc
    except (urllib.error.URLError, OSError, TimeoutError):
        return None
    try:
        try:
            code = response.getcode()
        except AttributeError:
            code = getattr(response, "code", None)
        headers = response.headers or {}
        reader = getattr(response, "read", None)
        raw = reader(8192) if reader else b""
        body = raw.decode("utf-8", errors="ignore") if isinstance(raw, bytes) else str(raw)
    except (OSError, ValueError, AttributeError):
        return None
    finally:
        try:
            response.close()
        except Exception:
            pass

    if not s3_response_signature(headers, body):
        return None
    match = _S3_ERROR_CODE_RE.search(body)
    error_code = match.group(1) if match else ""
    if code == 200:
        return "public"
    if code == 403 and error_code == "AccessDenied":
        return "exists_private"
    if code in {301, 307} and (
        error_code == "PermanentRedirect"
        or any(str(k).lower() == "x-amz-bucket-region" for k in headers)
    ):
        return "region_redirect"
    if code == 404 and error_code in {"NoSuchBucket", ""}:
        return "nonexistent"
    return None


def cloud_phase(runtime: Runtime) -> bool:
    out = path_for(runtime, "10_cloud")
    target_clean = runtime.target.replace(".", "-")
    buckets = [
        target_clean,
        f"www-{target_clean}",
        f"dev-{target_clean}",
        f"staging-{target_clean}",
        f"backup-{target_clean}",
        f"assets-{target_clean}",
        f"media-{target_clean}",
        f"static-{target_clean}",
    ]
    write_text(out / "buckets.txt", "\n".join(buckets) + "\n")
    accessible: list[str] = []
    bucket_status: list[str] = []
    lock = threading.Lock()
    status_labels = {
        "public": "PUBLIC",
        "exists_private": "EXISTS_PRIVATE",
        "region_redirect": "REGION_REDIRECT",
    }

    def probe_bucket(bucket: str) -> None:
        status = classify_s3_bucket(bucket)
        if not status or status == "nonexistent":
            return
        host = f"{bucket}.s3.amazonaws.com"
        label = status_labels[status]
        with lock:
            if status == "public":
                accessible.append(f"{host} -> HTTP 200 ({label})")
            bucket_status.append(f"{host} -> {label}")
        if status == "public":
            LOGGER.warn(f"Publicly accessible S3 bucket found: {bucket}")
        elif status == "exists_private":
            LOGGER.info(f"S3 bucket exists (public access denied): {bucket}")
        else:
            LOGGER.info(f"S3 bucket exists in another region: {bucket}")

    parallel_map(probe_bucket, buckets, max_workers=runtime.perf("cloud_probe_workers", 20))
    write_text(out / "accessible_buckets.txt", ("\n".join(accessible) + "\n") if accessible else "")
    write_text(out / "bucket_status.txt", ("\n".join(bucket_status) + "\n") if bucket_status else "")
    cloud_leaks = path_for(runtime, "05_urls/categorized/cloud_leaks.txt")
    if file_nonempty(cloud_leaks):
        append_text(out / "buckets.txt", read_text(cloud_leaks))
        unique_file(out / "buckets.txt")
    LOGGER.success("Cloud asset detection complete")
    return True


def secrets_phase(runtime: Runtime) -> bool:
    out = path_for(runtime, "11_secrets")
    if require_tool("trufflehog") and path_for(runtime, "07_js").exists():
        run_to_file(["trufflehog", "filesystem", str(path_for(runtime, "07_js")), "--json"], out / "trufflehog.json", timeout=1800)
    if require_tool("gitleaks"):
        run_to_file(["gitleaks", "detect", f"--source={runtime.workdir}", "--report-format=json", f"--report-path={out / 'gitleaks.json'}", "-q"], out / "gitleaks_runner.log", timeout=1800)
    regex_file = out / "regex_secrets.txt"
    dump = read_text(path_for(runtime, "07_js/js_content_dump.txt"))
    pattern = re.compile(r"(AKIA[0-9A-Z]{16}|api[_-]?key[\s]*=[\s]*['\"][a-zA-Z0-9_-]{10,}['\"]|token[\s]*=[\s]*['\"][a-zA-Z0-9_-]{20,}['\"]|secret[\s]*=[\s]*['\"][a-zA-Z0-9_-]{8,}['\"]|password[\s]*=[\s]*['\"][^'\"]{6,}['\"]|-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----)", re.I)
    matches = [match.group(0) for match in pattern.finditer(dump)]
    write_text(regex_file, ("\n".join(sorted(set(matches))) + "\n") if matches else "")
    LOGGER.info(f"Secrets found: {count_lines(regex_file)}")
    LOGGER.success("Secret scanning phase complete")
    return True


def screenshots_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "03_live_hosts/live.txt")
    out = path_for(runtime, "12_screenshots")
    if not file_nonempty(inp):
        LOGGER.warn("No live hosts found. Skipping screenshots.")
        return True
    if not require_tool("gowitness"):
        LOGGER.error("gowitness not found. Skipping screenshots.")
        return False
    run_to_file(["gowitness", "scan", "file", "-f", str(inp), "--screenshot-path", str(out), "--db-path", str(out / "gowitness.db"), "--threads", "10", "--timeout", "10"], out / "gowitness_runner.log", timeout=3600)
    LOGGER.success("Screenshot capture phase complete")
    return True


def api_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "03_live_hosts/live.txt")
    out = path_for(runtime, "13_api")
    if not file_nonempty(inp):
        LOGGER.warn("No live hosts found. Skipping API discovery.")
        return True
    if not require_tool("kr"):
        LOGGER.warn("Kiterunner (kr) not found. Skipping API discovery.")
        return True
    run_to_file(["kr", "scan", str(inp), "-A=apiroutes-260227:10000", "-x", "8", "-j", "15", "-v", "info"], out / "kiterunner_routes.txt", timeout=1800)
    run_to_file(["kr", "scan", str(inp), "-A=parameters-260227:5000", "-x", "5", "-j", "10", "-v", "info"], out / "kiterunner_params.txt", timeout=1800)
    api_endpoints = sorted({match.group(0) for match in URL_REGEX.finditer(read_text(out / "kiterunner_routes.txt"))})
    append_text(path_for(runtime, "05_urls/categorized/api_endpoints.txt"), ("\n".join(api_endpoints) + "\n") if api_endpoints else "")
    unique_file(path_for(runtime, "05_urls/categorized/api_endpoints.txt"))
    LOGGER.success("API endpoint discovery phase complete")
    return True


def github_phase(runtime: Runtime) -> bool:
    out = path_for(runtime, "14_github")
    token = runtime.api_key("github")
    if not token:
        LOGGER.warn("GitHub token not set. Skipping GitHub dorking.")
        ensure_phase_files(runtime, ["14_github/gitdorker_results.txt"])
        return True
    gitdorker = Path.home() / "tools/GitDorker/GitDorker.py"
    dorks = runtime.wordlist("github_dorks")
    if not gitdorker.exists() or not dorks.exists():
        LOGGER.warn("GitDorker or GitHub dorks file missing. Skipping.")
        ensure_phase_files(runtime, ["14_github/gitdorker_results.txt"])
        return True
    token_file = temp_file_path("github_token_")
    try:
        token_file.write_text(token, encoding="utf-8")
        run_to_file(["python3", str(gitdorker), "-tf", str(token_file), "-q", runtime.target, "-d", str(dorks), "-o", str(out / "gitdorker_results.txt")], out / "gitdorker_results.txt", timeout=1800, redirect_stdout=False)
    finally:
        token_file.unlink(missing_ok=True)
    LOGGER.success("GitHub dorking phase complete")
    return True


def origins_phase(runtime: Runtime) -> bool:
    out = path_for(runtime, "15_origins")
    ensure_phase_files(runtime, ["15_origins/origin_ips.txt"])
    if not require_tool("originiphunter"):
        LOGGER.warn("originiphunter not found. Skipping.")
        return True
    subs = path_for(runtime, "01_subdomains/all_subdomains.txt")
    if not file_nonempty(subs):
        LOGGER.warn("No subdomains found. Skipping origin IP hunting.")
        return True
    code, output = run_capture(["originiphunter"], input_text=read_text(subs), timeout=1800)
    write_text(out / "origin_ips.txt", output)
    LOGGER.info(f"Origin IPs: {count_lines(out / 'origin_ips.txt')}")
    LOGGER.success("Origin IP hunting phase complete")
    return True


def analyzer_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "03_live_hosts/live.txt")
    out = path_for(runtime, "intelligence/response_anomalies.txt")
    if not file_nonempty(inp):
        LOGGER.warn("No live hosts found. Skipping response analysis.")
        out.touch(exist_ok=True)
        return True
    lines = ["# Response Anomaly Analysis for " + runtime.target, "# Generated: " + now_iso(), ""]
    targets = [u for u in read_text(inp).splitlines() if u.strip()][:50]

    def analyze_url(url: str) -> list[str]:
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "recon-python"}, method="GET")
            with urllib.request.urlopen(request, timeout=10) as response:
                headers = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
                body = response.read().decode("utf-8", errors="ignore")
        except Exception:
            return []
        combined = headers + "\n" + body
        findings: list[str] = []
        if re.search(r"stack trace|java\.lang|traceback|at line ", combined, re.I):
            findings.append(f"[DEBUG_EXPOSURE] {url} -> Stack trace / debug info in response")
        if re.search(r"sql syntax|mysql_fetch|ORA-[0-9]|Microsoft SQL|SQLite", combined, re.I):
            findings.append(f"[SQL_ERROR] {url} -> SQL error message exposed")
        if re.search(r"api_key|apikey|access_token|client_secret", combined, re.I):
            findings.append(f"[TOKEN_EXPOSURE] {url} -> API token/key in response")
        if re.search(r"root:|/etc/passwd|/bin/bash", combined, re.I):
            findings.append(f"[LFI_INDICATOR] {url} -> Possible file inclusion output")
        server = next((line for line in headers.splitlines() if line.lower().startswith("server:")), "")
        if server:
            findings.append(f"[TECH_DISCLOSURE] {url} -> {server}")
        if re.search(r'"message"\s*:\s*"Internal Server Error"', combined, re.I):
            findings.append(f"[SERVER_ERROR] {url} -> Internal server error leaked in JSON")
        if re.search(r"eyJ[a-zA-Z0-9_-]{10,}", combined):
            findings.append(f"[JWT_EXPOSED] {url} -> JWT token visible in response")
        return findings

    workers = runtime.perf("analyzer_workers", 15)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets) or 1))) as pool:
        for findings in pool.map(analyze_url, targets):
            lines.extend(findings)
    write_text(out, "\n".join(lines) + "\n")
    LOGGER.success("Response anomaly analysis complete")
    return True


def hypothesis_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "05_urls/all_urls.txt")
    out = path_for(runtime, "intelligence/hypotheses.txt")
    if not file_nonempty(inp):
        LOGGER.warn("No URLs found. Skipping hypothesis generation.")
        out.touch(exist_ok=True)
        return True
    urls = read_text(inp).splitlines()
    lines = [f"# Vulnerability Hypotheses for {runtime.target}", f"# Generated: {now_iso()}", "# --------------------------------------------"]
    def add_block(pattern: str, limit: int, text: list[str]) -> None:
        matches = [url for url in urls if re.search(pattern, url, re.I)][:limit]
        for url in matches:
            lines.append(f"[{url}]")
            lines.extend(text)
            lines.append("")
    add_block(r"/api/|/v[0-9]+/", 20, ["  -> TEST: IDOR / BOLA", "  -> TEST: Mass assignment", "  -> TEST: HTTP method switching"])
    add_block(r"upload|file", 10, ["  -> TEST: File upload bypass", "  -> TEST: Path traversal", "  -> TEST: Webshell upload"])
    add_block(r"redirect|return|goto|url=|r=|u=|dest=", 10, ["  -> TEST: Open redirect", "  -> TEST: SSRF against 169.254.169.254"])
    add_block(r"graphql", 5, ["  -> TEST: Introspection", "  -> TEST: GraphQL BOLA", "  -> TEST: Depth attack"])
    add_block(r"admin|dashboard|manage", 10, ["  -> TEST: Auth bypass", "  -> TEST: Privilege escalation", "  -> TEST: Default credentials"])
    add_block(r"login|signin|auth|oauth", 10, ["  -> TEST: Brute force", "  -> TEST: OAuth misconfiguration", "  -> TEST: ATO via reset flow"])
    add_block(r"reset|forgot|password", 5, ["  -> TEST: Host header injection", "  -> TEST: Weak token entropy"])
    if file_nonempty(path_for(runtime, "07_js/extracted_secrets.txt")):
        lines.extend(["[JS SECRETS DETECTED]", f"  -> REVIEW: {path_for(runtime, '07_js/extracted_secrets.txt')}", "  -> TEST: Use leaked tokens/keys directly against API", ""])
    if file_nonempty(path_for(runtime, "09_vulns/takeovers_nuclei.txt")):
        lines.extend(["[SUBDOMAIN TAKEOVER CANDIDATES DETECTED]", f"  -> VERIFY: {path_for(runtime, '09_vulns/takeovers_nuclei.txt')}", ""])
    write_text(out, "\n".join(lines) + "\n")
    LOGGER.success("Vulnerability hypothesis generation complete")
    return True


def chaining_phase(runtime: Runtime) -> bool:
    out = path_for(runtime, "intelligence/bug_chains.txt")
    lines = [f"# Bug Chain Analysis for {runtime.target}", f"# Generated: {now_iso()}"]
    if file_nonempty(path_for(runtime, "07_js/extracted_secrets.txt")) and file_nonempty(path_for(runtime, "05_urls/categorized/api_endpoints.txt")):
        lines.extend(["", "[CHAIN] API token leaked in JS + API endpoint -> Potential Account Takeover", "  Step 1: Extract token from 07_js/extracted_secrets.txt", "  Step 2: Use token against 05_urls/categorized/api_endpoints.txt"])
    if file_nonempty(path_for(runtime, "05_urls/categorized/upload_endpoints.txt")) and file_nonempty(path_for(runtime, "05_urls/categorized/admin_panels.txt")):
        lines.extend(["", "[CHAIN] Upload endpoint + Admin panel -> Possible RCE or Privilege Escalation", "  Step 1: Upload webshell", "  Step 2: Access shell via admin context"])
    if re.search(r"redirect|goto|return", read_text(path_for(runtime, "05_urls/categorized/interesting_endpoints.txt")), re.I) and re.search(r"oauth|auth", read_text(path_for(runtime, "05_urls/categorized/login_flows.txt")), re.I):
        lines.extend(["", "[CHAIN] Open redirect + OAuth -> OAuth token hijacking", "  Step 1: Confirm open redirect", "  Step 2: Craft redirect_uri chain"])
    if re.search(r"url=|r=|u=|dest=", read_text(path_for(runtime, "05_urls/categorized/interesting_endpoints.txt")), re.I) and file_nonempty(path_for(runtime, "10_cloud/buckets.txt")):
        lines.extend(["", "[CHAIN] SSRF candidate + Cloud environment -> AWS metadata exfiltration", "  Step 1: Test SSRF candidate", "  Step 2: Target http://169.254.169.254/latest/meta-data/"])
    if file_nonempty(path_for(runtime, "09_vulns/takeovers_nuclei.txt")):
        lines.extend(["", "[CHAIN] Subdomain takeover -> Cookie scope hijacking", "  Step 1: Claim the subdomain", "  Step 2: Abuse parent-domain cookie scope"])
    write_text(out, "\n".join(lines) + "\n")
    LOGGER.success("Bug chain analysis complete")
    return True


def scoring_phase(runtime: Runtime) -> bool:
    inp = path_for(runtime, "05_urls/all_urls.txt")
    out = path_for(runtime, "reports/prioritized_targets.json")
    if not file_nonempty(inp):
        LOGGER.warn("No URLs found. Skipping scoring.")
        write_text(out, "[]\n")
        return True
    scored = []
    for url in read_text(inp).splitlines():
        score = 0
        tags = []
        checks = [
            (r"admin", 50, "admin"),
            (r"graphql", 50, "graphql"),
            (r"/api/v[0-9]", 45, "api_versioned"),
            (r"/api/", 40, "api"),
            (r"auth|oauth|token", 40, "auth"),
            (r"login|signin", 35, "login"),
            (r"upload|file", 30, "upload"),
            (r"redirect|goto", 25, "redirect_ssrf"),
            (r"reset|password", 25, "password_reset"),
            (r"=[0-9]{1,10}$", 20, "idor_candidate"),
            (r"debug|test|dev", 15, "debug_env"),
            (r"backup|\.bak", 20, "backup"),
            (r"\.env|config|\.sql", 30, "sensitive_file"),
        ]
        for pattern, value, tag in checks:
            if re.search(pattern, url, re.I):
                score += value
                tags.append(tag)
        if score:
            scored.append({"url": url, "score": score, "tags": tags})
    scored.sort(key=lambda item: item["score"], reverse=True)
    write_text(out, json.dumps(scored, indent=2) + "\n")
    LOGGER.success("Priority scoring complete")
    return True


def diff_phase(runtime: Runtime) -> bool:
    previous = path_for(runtime, "meta/previous_subdomains.txt")
    current = path_for(runtime, "01_subdomains/all_subdomains.txt")
    out = path_for(runtime, "intelligence/diff_new_assets.txt")
    if previous.exists():
        prev = set(read_text(previous).splitlines())
        cur = set(read_text(current).splitlines())
        new = sorted(cur - prev)
        write_text(out, ("\n".join(new) + "\n") if new else "")
        if new:
            LOGGER.warn(f"NEW ASSETS DETECTED: {len(new)} new subdomains since last run!")
            notify(runtime, f"{len(new)} new subdomains found for {runtime.target}")
        else:
            LOGGER.info("No new assets detected since last run.")
    else:
        LOGGER.info("No previous run found. Diff will be available on next run.")
        out.touch(exist_ok=True)
    if current.exists():
        shutil.copyfile(current, previous)
    LOGGER.success("Differential asset analysis complete")
    return True


def burp_send_to_scanner(runtime: Runtime, url_file: Path) -> None:
    if not runtime.burp_api_key:
        return
    for url in read_text(url_file).splitlines():
        http_post(
            f"{runtime.burp_api_url}/v0.1/scan",
            {"urls": [url], "scan_configurations": [{"name": "Crawl strategy - fastest"}]},
            headers={"Authorization": f"Bearer {runtime.burp_api_key}"},
        )
        LOGGER.info(f"Sent to Burp scanner: {url}")


def burp_send_interesting(runtime: Runtime) -> None:
    if not runtime.burp_api_key or not runtime.burp_send_interesting:
        return
    for relative in [
        "05_urls/categorized/admin_panels.txt",
        "05_urls/categorized/api_endpoints.txt",
        "05_urls/categorized/upload_endpoints.txt",
        "05_urls/categorized/login_flows.txt",
    ]:
        path = path_for(runtime, relative)
        if path.exists():
            burp_send_to_scanner(runtime, path)


def burp_export_xml(runtime: Runtime) -> None:
    out = path_for(runtime, "reports/burp_export.xml")
    live_file = path_for(runtime, "03_live_hosts/live.txt")
    if not file_nonempty(live_file):
        LOGGER.warn("No live hosts found. Skipping Burp XML export.")
        return
    parts = ['<?xml version="1.0" ?>', "<items burpVersion=\"2.0\" exportTime=\"" + datetime.now().ctime() + "\">"]
    for url in read_text(live_file).splitlines():
        parsed = urllib.parse.urlparse(url)
        host = parsed.netloc
        proto = parsed.scheme
        port = parsed.port or (443 if proto == "https" else 80)
        path = parsed.path or "/"
        parts.extend(
            [
                "<item>",
                f"  <url>{html.escape(url)}</url>",
                f"  <host>{html.escape(host)}</host>",
                f"  <port>{port}</port>",
                f"  <protocol>{proto}</protocol>",
                f"  <path>{html.escape(path)}</path>",
                "  <method>GET</method>",
                "  <request></request>",
                "  <response></response>",
                "</item>",
            ]
        )
    parts.append("</items>")
    write_text(out, "\n".join(parts) + "\n")
    LOGGER.info(f"Burp export saved to {out}")


def decision_phase(runtime: Runtime) -> bool:
    out = path_for(runtime, "intelligence/decision_report.txt")
    lines = [f"# Priority Decision Report for {runtime.target}", f"# Generated: {now_iso()}", "# --------------------------------------------"]
    checks = [
        ("05_urls/categorized/api_endpoints.txt", "[CRITICAL PRIORITY] API endpoints found -> Focus on IDOR, BOLA, Mass Assignment"),
        ("05_urls/categorized/upload_endpoints.txt", "[HIGH PRIORITY] Upload endpoints found -> Test file upload bypass, RCE"),
        ("05_urls/categorized/admin_panels.txt", "[HIGH PRIORITY] Admin panels found -> Test auth bypass, default credentials"),
        ("07_js/extracted_secrets.txt", "[CRITICAL PRIORITY] Secrets in JS -> Immediately test leaked credentials"),
        ("09_vulns/takeovers_nuclei.txt", "[CRITICAL PRIORITY] Subdomain takeover candidates -> Verify and claim"),
        ("09_vulns/nuclei_critical.txt", "[CRITICAL PRIORITY] Critical nuclei findings -> Verify immediately"),
        ("09_vulns/nuclei_high.txt", "[HIGH PRIORITY] High nuclei findings -> Verify and exploit"),
        ("10_cloud/accessible_buckets.txt", "[HIGH PRIORITY] Accessible cloud storage -> Check for sensitive data"),
        ("05_urls/categorized/login_flows.txt", "[MEDIUM PRIORITY] Login flows found -> Test OAuth, password reset, brute force"),
        ("05_urls/categorized/idor_candidates.txt", "[MEDIUM PRIORITY] IDOR candidates -> Test parameter manipulation"),
    ]
    for relative, message in checks:
        if file_nonempty(path_for(runtime, relative)):
            lines.append(message)
    if "graphql" in read_text(path_for(runtime, "05_urls/all_urls.txt")).lower():
        lines.append("[HIGH PRIORITY] GraphQL detected -> Test introspection, depth attacks")
    content = "\n".join(lines) + "\n"
    write_text(out, content)
    print(content)
    LOGGER.success("Priority decision report generated")
    return True


def reporting_phase(runtime: Runtime) -> bool:
    reports = path_for(runtime, "reports")
    stats = {
        "subdomains": count_lines(path_for(runtime, "01_subdomains/all_subdomains.txt")),
        "live_hosts": count_lines(path_for(runtime, "03_live_hosts/live.txt")),
        "urls": count_lines(path_for(runtime, "05_urls/all_urls.txt")),
        "js_files": count_lines(path_for(runtime, "07_js/js_urls.txt")),
        "parameters": count_lines(path_for(runtime, "08_params/all_params.txt")),
        "nuclei_critical": count_lines(path_for(runtime, "09_vulns/nuclei_critical.txt")),
        "nuclei_high": count_lines(path_for(runtime, "09_vulns/nuclei_high.txt")),
        "secrets_found": count_lines(path_for(runtime, "11_secrets/regex_secrets.txt")),
        "takeover_candidates": count_lines(path_for(runtime, "09_vulns/takeovers_nuclei.txt")),
    }
    write_text(reports / "summary.json", json.dumps({"target": runtime.target, "timestamp": now_iso(), "stats": stats}, indent=2) + "\n")
    markdown = [
        f"# Recon Report: {runtime.target}",
        f"**Date**: {now_iso()}",
        "",
        "## Executive Summary",
        "| Metric | Count |",
        "|--------|-------|",
    ]
    for key, value in stats.items():
        markdown.append(f"| {key.replace('_', ' ').title()} | {value} |")
    markdown.extend(
        [
            "",
            "## Priority Actions",
            read_text(path_for(runtime, "intelligence/decision_report.txt")) or "_No decision report generated._",
            "",
            "## Critical Findings",
            "```",
            read_text(path_for(runtime, "09_vulns/nuclei_critical.txt")) or "_None detected._",
            "```",
            "",
            "## High Findings",
            "```",
            read_text(path_for(runtime, "09_vulns/nuclei_high.txt")) or "_None detected._",
            "```",
            "",
            "## Subdomain Takeovers",
            "```",
            read_text(path_for(runtime, "09_vulns/takeovers_nuclei.txt")) or "_None detected._",
            "```",
            "",
            "## Secrets Detected",
            "```",
            first_n_lines(path_for(runtime, "11_secrets/regex_secrets.txt"), 20) or "_None detected._",
            "```",
            "",
            "## Bug Chains",
            read_text(path_for(runtime, "intelligence/bug_chains.txt")) or "_No chains detected._",
            "",
            "## Vulnerability Hypotheses",
            read_text(path_for(runtime, "intelligence/hypotheses.txt")) or "_No hypotheses generated._",
            "",
            "## All Subdomains (first 100)",
            "```",
            first_n_lines(path_for(runtime, "01_subdomains/all_subdomains.txt"), 100) or "_None found._",
            "```",
            "",
        ]
    )
    write_text(reports / "summary.md", "\n".join(markdown))
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>RECON Report</title>
<style>
body{{background:#0d1117;color:#c9d1d9;font-family:Arial,sans-serif;padding:20px;line-height:1.5}}
.container{{max-width:1200px;margin:0 auto}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:20px 0}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px}}
pre{{white-space:pre-wrap;word-break:break-word;background:#0d1117;border:1px solid #30363d;padding:12px;border-radius:6px}}
h1,h2{{color:#58a6ff}}
</style>
</head>
<body>
<div class="container">
<h1>RECON Report</h1>
<p>Target: <strong>{html.escape(runtime.target)}</strong> · Generated: {html.escape(now_iso())}</p>
<div class="stats">
{''.join(f'<div class="card"><strong>{html.escape(key)}</strong><br>{value}</div>' for key, value in stats.items())}
</div>
<h2>Critical Findings</h2>
<pre>{html.escape(read_text(path_for(runtime, "09_vulns/nuclei_critical.txt")) or "None detected.")}</pre>
<h2>High Findings</h2>
<pre>{html.escape(read_text(path_for(runtime, "09_vulns/nuclei_high.txt")) or "None detected.")}</pre>
<h2>Takeovers</h2>
<pre>{html.escape(read_text(path_for(runtime, "09_vulns/takeovers_nuclei.txt")) or "None detected.")}</pre>
<h2>Secrets</h2>
<pre>{html.escape(first_n_lines(path_for(runtime, "11_secrets/regex_secrets.txt"), 20) or "None detected.")}</pre>
<h2>Bug Chains</h2>
<pre>{html.escape(read_text(path_for(runtime, "intelligence/bug_chains.txt")) or "No chains detected.")}</pre>
<h2>Hypotheses</h2>
<pre>{html.escape(first_n_lines(path_for(runtime, "intelligence/hypotheses.txt"), 100) or "No hypotheses generated.")}</pre>
</div>
</body>
</html>
"""
    write_text(reports / "summary.html", html_content)
    write_text(
        reports / "h1_report_template.md",
        "## Summary\n[Brief 1-2 sentence description of the vulnerability]\n\n## Severity\n[Critical / High / Medium / Low]\n\n## Steps To Reproduce\n1. \n2. \n3. \n\n## Impact\n[What can an attacker do with this?]\n\n## Supporting Material / References\n- Screenshot:\n- Request/Response:\n- Tool output:\n\n## Remediation\n[Brief fix recommendation]\n",
    )
    findings = parse_json_lines(path_for(runtime, "09_vulns/nuclei_critical.json")) + parse_json_lines(path_for(runtime, "09_vulns/nuclei_high.json"))
    write_text(reports / "findings.json", json.dumps(findings, indent=2) + "\n")
    burp_export_xml(runtime)
    LOGGER.success(f"All reports generated in {reports}/")
    return True


def print_dashboard(runtime: Runtime) -> None:
    stats = {
        "Subdomains Discovered": count_lines(path_for(runtime, "01_subdomains/all_subdomains.txt")),
        "Live Hosts": count_lines(path_for(runtime, "03_live_hosts/live.txt")),
        "URLs Collected": count_lines(path_for(runtime, "05_urls/all_urls.txt")),
        "JS Files": count_lines(path_for(runtime, "07_js/js_urls.txt")),
        "Parameters": count_lines(path_for(runtime, "08_params/all_params.txt")),
        "Critical Findings": count_lines(path_for(runtime, "09_vulns/nuclei_critical.txt")),
        "High Findings": count_lines(path_for(runtime, "09_vulns/nuclei_high.txt")),
        "Secrets Found": count_lines(path_for(runtime, "11_secrets/regex_secrets.txt")),
        "Takeover Candidates": count_lines(path_for(runtime, "09_vulns/takeovers_nuclei.txt")),
    }
    print(f"\nRECON COMPLETE - {runtime.target}")
    for key, value in stats.items():
        print(f"  {key:<24} {value}")
    print(f"  Reports saved to: {runtime.workdir / 'reports'}\n")


def run_all_phases(runtime: Runtime) -> None:
    run_phase(runtime, "subdomains", subdomains_phase)
    run_phase(runtime, "dns", dns_phase)
    run_phase(runtime, "probe", probe_phase)
    run_phase(runtime, "ports", ports_phase)
    run_phase(runtime, "urls", urls_phase)
    run_phase(runtime, "analyzer", analyzer_phase)
    run_phase(runtime, "hypothesis", hypothesis_phase)
    run_phase(runtime, "content", content_phase)
    run_phase(runtime, "js", js_phase)
    run_phase(runtime, "params", params_phase)
    run_phase(runtime, "vulns", vulns_phase)
    run_phase(runtime, "cloud", cloud_phase)
    run_phase(runtime, "secrets", secrets_phase)
    run_phase(runtime, "screenshots", screenshots_phase)
    run_phase(runtime, "api", api_phase)
    run_phase(runtime, "github", github_phase)
    run_phase(runtime, "origins", origins_phase)
    run_phase(runtime, "chaining", chaining_phase)
    run_phase(runtime, "scoring", scoring_phase)
    diff_phase(runtime)
    if runtime.burp_enabled and not runtime.no_burp:
        burp_send_interesting(runtime)
    run_phase(runtime, "decision", decision_phase)
    run_phase(runtime, "reporting", reporting_phase)


def run_for_list(runtime: Runtime, list_file: Path) -> None:
    if not list_file.exists():
        LOGGER.error(f"Domain list file not found: {list_file}")
        raise SystemExit(1)
    domains = [line.strip() for line in read_text(list_file).splitlines() if line.strip() and not line.strip().startswith("#")]
    total = len(domains)
    for idx, domain in enumerate(domains, start=1):
        LOGGER.info("===========================================")
        LOGGER.info(f"Processing domain {idx}/{total}: {domain}")
        LOGGER.info("===========================================")
        runtime.target = domain
        runtime.target_mode = "single"
        init_workspace(runtime)
        run_all_phases(runtime)
        print_dashboard(runtime)


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False, prog="recon.py")
    parser.add_argument("-d", "--domain")
    parser.add_argument("-w", "--wildcard")
    parser.add_argument("-l", "--list")
    parser.add_argument("-c", "--company")
    parser.add_argument("--phase")
    parser.add_argument("--skip")
    parser.add_argument("--only")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--no-burp", action="store_true")
    parser.add_argument("--no-notify", action="store_true")
    parser.add_argument("--threads", type=int)
    parser.add_argument("--rate", type=int)
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--output")
    parser.add_argument("-h", "--help", action="help")
    return parser


def install_signal_handlers(runtime: Runtime) -> None:
    def handler(signum, _frame) -> None:
        runtime.interrupt_count += 1
        signal_name = signal.Signals(signum).name
        if runtime.shutdown_in_progress:
            if runtime.interrupt_count >= 2:
                LOGGER.warn("Second interrupt received. Force-stopping remaining processes...")
                PROCESSES.kill_all()
                PROCESSES.reap_all(timeout=2)
                raise SystemExit(130)
            return
        runtime.shutdown_in_progress = True
        LOGGER.warn(f"Received {signal_name}. Stopping gracefully. Press Ctrl+C again to force stop.")
        PROCESSES.begin_shutdown()
        if runtime.workdir and runtime.current_phase and path_for(runtime, "meta/state.json").exists():
            state_mark(runtime, runtime.current_phase, "failed", f"Interrupted by user ({signal_name})")
        deadline = time.monotonic() + 10
        while PROCESSES.has_running() and time.monotonic() < deadline:
            time.sleep(0.2)
        if PROCESSES.has_running():
            PROCESSES.kill_all()
        PROCESSES.reap_all(timeout=2)
        LOGGER.warn("Recon interrupted by user. Exiting.")
        raise SystemExit(130)

    signal.signal(signal.SIGINT, handler)
    signal.signal(signal.SIGTERM, handler)


def main(argv: Sequence[str] | None = None) -> int:
    geteuid = getattr(os, "geteuid", lambda: -1)
    if geteuid() == 0 and os.environ.get("ALLOW_ROOT") != "1":
        print("[FATAL] Do not run recon.py as root. Use a regular user account.", file=sys.stderr)
        return 1
    script_dir = Path(__file__).resolve().parent
    parser = make_parser()
    args = parser.parse_args(argv)
    config = load_config(args.config, script_dir)
    runtime = Runtime(args=args, config=config)
    install_signal_handlers(runtime)
    banner()
    if not runtime.target_mode:
        interactive_menu(runtime)
    if not runtime.target and runtime.target_mode != "list":
        LOGGER.error("No target specified.")
        parser.print_help()
        return 1
    if runtime.target_mode == "list":
        run_for_list(runtime, Path(runtime.target_list))
        LOGGER.success("All domains in list processed.")
        return 0
    check_previous_run(runtime)
    init_workspace(runtime)
    start = time.time()
    LOGGER.info(f"Recon started for: {runtime.target} (mode: {runtime.target_mode})")
    append_text(path_for(runtime, "meta/execution.log"), f"Start: {datetime.now().ctime()}\n")
    run_all_phases(runtime)
    elapsed = int(time.time() - start)
    print_dashboard(runtime)
    state_print_summary(runtime)
    LOGGER.success(f"Total execution time: {elapsed}s")
    notify(runtime, f"Full recon completed for {runtime.target} in {elapsed}s - check reports")
    return 0


# if __name__ == "__main__":
#     raise SystemExit(main())

if __name__ == "__main__":
    raise SystemExit(main())