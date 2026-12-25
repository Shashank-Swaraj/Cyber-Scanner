"""Scores this scanner, and Dalfox if you have it, on cases whose right answers are known.

    python3 bench/compare.py build/cyberscan [--dalfox PATH] [--owasp FOLDER]

Without --owasp it uses the local test site. With it, it uses the 455 XSS cases of OWASP Benchmark:
FOLDER is a copy of https://github.com/OWASP-Benchmark/BenchmarkJava whose server is running
(./runBenchmark.sh). Both scanners are told about the same inputs, and neither is given the answers.
"""
import argparse
import csv
import json
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ElementTree
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))
import server  # noqa: E402


class Case(NamedTuple):
    name: str
    vulnerable: bool
    kind: str
    url: str
    data: str = ""
    header: str = ""
    cookie: str = ""


class Answer(NamedTuple):
    found: bool
    by_value: bool  # found without testing the names of fields
    requests: int = 0
    error: str = ""


def local_cases(site):
    for path, page in server.PAGES.items():
        words = server.scan_arguments(site, path)
        given = {words[i]: words[i + 1] for i in range(0, len(words) - 1, 2)}
        yield Case(path, page.vulnerable, page.reads, *(given.get(option, "") for option in ("--url", "--data", "--header", "--cookie")))


def owasp_cases(folder):
    with open(folder / "expectedresults-1.2.csv", newline="") as file:
        real = {row[0]: row[2] == "true" for row in csv.reader(file) if row[1] == "xss"}
    for test in ElementTree.parse(folder / "data" / "benchmark-crawler-http.xml").getroot():
        name = test.get("tcName")
        if name not in real:
            continue
        sent = {kind: [(field.get("name"), field.get("value")) for field in test.findall(kind)]
                for kind in ("header", "cookie", "formparam", "getparam")}
        query, data = ("&".join(f"{quote(key)}={quote(value)}" for key, value in sent[kind]) for kind in ("getparam", "formparam"))
        kind = {"formparam": "form", "getparam": "query"}.get(first := next(kind for kind in sent if sent[kind]), first)
        # Some pages repeat the name of a field, not its value. There the name is what the crawler calls "SafeText".
        if any(key == "SafeText" for key, _ in sent["formparam"]):
            kind = "form name"
        yield Case(name, real[name], kind, test.get("URL") + (f"?{query}" if query else ""), data,
                   "".join(f"{key}: {value}" for key, value in sent["header"]),
                   "; ".join(f"{key}={value}" for key, value in sent["cookie"]))


def cyberscan(program, case):
    command = [program, "--url", case.url, "--rate", "0", "--threads", "2", "--insecure", "--names"]
    for option, value in (("--data", case.data), ("--header", case.header), ("--cookie", case.cookie)):
        command += [option, value] if value else []
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "report.jsonl"
        done = subprocess.run([*command, "--output", str(report)], cwd=ROOT, capture_output=True, text=True, timeout=300)
        if done.returncode not in (0, 1):
            return Answer(False, False, error=(done.stderr or done.stdout)[-300:])
        *lines, summary = map(json.loads, report.read_text().splitlines())
    found = [line for line in lines if line["verdict"] == "VULNERABLE"]
    return Answer(bool(found), any(not line["place"].endswith(" name") for line in found), summary["planned"] + summary["retries"])


def dalfox(program, case):
    command = [program, "scan", case.url, "--silence", "--format", "json", "--skip-mining", "--workers", "4"]
    if case.data:
        command += ["--method", "POST", "--data", case.data]
    for option, value in (("--headers", case.header), ("--cookies", case.cookie)):
        command += [option, value] if value else []
    try:
        done = subprocess.run(command, cwd=tempfile.gettempdir(), capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return Answer(False, False, error="took more than 5 minutes")
    try:
        reply = json.loads(done.stdout)
    except json.JSONDecodeError:
        return Answer(False, False, error=(done.stderr or done.stdout)[-300:] or "no reply")
    found = any(finding["type"] == "V" for finding in reply["findings"])  # V: verified. R only means "came back"
    if reply["meta"]["incomplete"] and not found:
        return Answer(False, False, error="reported its own scan as incomplete")
    return Answer(found, found, reply["meta"]["total_requests"])


def percent(part, whole):
    return f"{part / whole:.1%}" if whole else "-"


def show(title, cases, answers, field="found"):
    done = [(case, answer) for case, answer in zip(cases, answers) if not answer.error]
    real = [getattr(answer, field) for case, answer in done if case.vulnerable]
    safe = [getattr(answer, field) for case, answer in done if not case.vulnerable]
    line = f"  {title:26} {sum(real):4} of {len(real):<4} {sum(safe):4} of {len(safe):<4}"
    if real and safe:
        line += f" {percent(sum(real), sum(real) + sum(safe)):>9} {percent(sum(real), len(real)):>7}"
        line += f" {100 * (sum(real) / len(real) - sum(safe) / len(safe)):7.1f}"
    print(line)


def score(name, run, program, cases, at_once):
    started = time.monotonic()
    with ThreadPoolExecutor(at_once) as pool:
        answers = list(pool.map(lambda case: run(program, case), cases))
    print(f"\n{name}: {len(cases)} cases in {time.monotonic() - started:.0f} s, {sum(answer.requests for answer in answers)} requests")
    print(f"  {'':26} {'bugs found':>12} {'false alarms':>12} {'precision':>9} {'recall':>7} {'score':>7}")
    show("all cases", cases, answers)
    for kind in dict.fromkeys(case.kind for case in cases):
        chosen = [i for i, case in enumerate(cases) if case.kind == kind]
        show(f"  {kind}", [cases[i] for i in chosen], [answers[i] for i in chosen])
    if any(answer.found != answer.by_value for answer in answers):
        show("without --names", cases, answers, "by_value")
    for case, answer in zip(cases, answers):
        if answer.error:
            print(f"  not finished: {case.name}: {answer.error.strip()}")
    for label, wanted in (("missed", True), ("false alarms", False)):
        wrong = [case.name for case, answer in zip(cases, answers)
                 if not answer.error and case.vulnerable == wanted and answer.found != wanted]
        if wrong:
            more = f" and {len(wrong) - 12} more" if len(wrong) > 12 else ""
            print(f"  {label}: {', '.join(wrong[:12])}{more}")
    return answers


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("cyberscan", type=Path)
    parser.add_argument("--dalfox", type=Path)
    parser.add_argument("--owasp", type=Path)
    parser.add_argument("--at-once", type=int, default=2, help="cases to run at the same time (default 2)")
    options = parser.parse_args()
    running = None
    if options.owasp:
        chosen = list(owasp_cases(options.owasp))
    else:
        running, address = server.start()
        chosen = list(local_cases(address))
    score("Cyber Scanner", cyberscan, str(options.cyberscan.resolve()), chosen, options.at_once)
    if options.dalfox:
        score("Dalfox", dalfox, str(options.dalfox.resolve()), chosen, options.at_once)
    if running:
        running.shutdown()
    print("\nScore: share of real bugs found minus share of safe pages reported, times 100. Guessing gives 0.")
