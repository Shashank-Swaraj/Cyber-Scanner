"""Measures how accurate and how fast the scanner is, on the local test site.

    python3 bench/run_bench.py build/cyberscan [--accuracy-only]
"""
import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))
import server  # noqa: E402


def scan(program, arguments, threads):
    """The exit code and the summary of one scan."""
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "report.jsonl"
        done = subprocess.run([program, *arguments, "--rate", "0", "--threads", str(threads), "--output", str(report)],
                              cwd=ROOT, stdout=subprocess.DEVNULL, timeout=120)
        return done.returncode, json.loads(report.read_text().splitlines()[-1])


def accuracy(program, site):
    with ThreadPoolExecutor(4) as pool:
        codes = pool.map(lambda path: scan(program, server.scan_arguments(site, path), 2)[0], server.PAGES)
        answers = dict(zip(server.PAGES, codes))
    if 2 in answers.values():
        sys.exit("A scan did not finish, so accuracy cannot be measured.")
    by_url = [path for path, page in server.PAGES.items() if page.reads == "query"]
    print_accuracy("input in the URL", by_url, answers)
    others = [path for path in server.PAGES if path not in by_url]
    print_accuracy("input in forms, field names, headers and cookies", others, answers)


def print_accuracy(title, paths, answers):
    tally = {(real, found): [] for real in (True, False) for found in (True, False)}
    for path in paths:
        tally[server.PAGES[path].vulnerable, answers[path] == 1].append(path)
    caught, missed, false_alarms = tally[True, True], tally[True, False], tally[False, True]
    print(f"Accuracy on {len(paths)} labelled pages: {title}")
    print(f"  real bugs found:  {len(caught)} of {len(caught) + len(missed)}   missed: {', '.join(missed) or 'none'}")
    print(f"  false alarms:     {len(false_alarms)} of {len(false_alarms) + len(tally[False, False])}   {', '.join(false_alarms)}")
    print(f"  precision {len(caught) / max(1, len(caught) + len(false_alarms)):.0%}, recall {len(caught) / max(1, len(caught) + len(missed)):.0%}")


def speed(program, site):
    query = "&".join(f"p{i}=1" for i in range(10))  # 10 parameters x 7 probes = 70 requests
    print("\nSpeed: 70 requests to a page that takes 100 ms")
    base = None
    for threads in (1, 4, 16):
        code, summary = scan(program, ["--url", f"{site}/slow?{query}"], threads)
        if code != 0 or summary["succeeded"] != 70:
            sys.exit("A scan did not finish, so speed cannot be measured.")
        seconds = summary["elapsed_ms"] / 1000
        base = base or seconds
        print(f"  {threads:2} threads: {seconds:5.2f} s   {base / seconds:4.1f}x")


if __name__ == "__main__":
    scanner = str(Path(sys.argv[1]).resolve())
    running, address = server.start()
    accuracy(scanner, address)
    if "--accuracy-only" not in sys.argv:
        speed(scanner, address)
    running.shutdown()
