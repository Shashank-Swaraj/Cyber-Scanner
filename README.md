# Cyber Scanner

A command-line scanner for reflected cross-site scripting (XSS), written in C++20.

It sends harmless test strings to URL parameters, form fields, headers and cookies, parses each reply as a browser would,
and reports a bug only if the input became a tag, an attribute or a `javascript:` link. It does not search for text that
looks dangerous.

> Only scan sites you own or have written permission to test.

## Build

Needs Linux or WSL, CMake 3.28+, a C++20 compiler and libcurl 7.85+. On Ubuntu 24.04:

```bash
sudo apt install g++ cmake libcurl4-openssl-dev python3
cmake -B build
cmake --build build -j 2
ctest --test-dir build --output-on-failure
```

`-j 2` uses two processor cores. Raise it for a faster build, or leave it low on a laptop that runs hot.

The first build downloads [Lexbor](https://github.com/lexbor/lexbor) (HTML parser) and
[Catch2](https://github.com/catchorg/Catch2) (tests), each fixed to one release and checked against its hash.

## Try it

```bash
python3 tests/fixtures/server.py 8000                                   # a test site with known bugs
./build/cyberscan --url "http://127.0.0.1:8000/text?q=test"             # vulnerable
./build/cyberscan --url "http://127.0.0.1:8000/safe-text?q=test"        # correctly escaped
```

Other kinds of input, on the same test site:

```bash
./build/cyberscan --url http://127.0.0.1:8000/form-text --data "q=test"                # a POST request
./build/cyberscan --url http://127.0.0.1:8000/form-names --data "q=test" --names       # names of fields, too
./build/cyberscan --url http://127.0.0.1:8000/header-text --header "Referer: test"     # a header
./build/cyberscan --url http://127.0.0.1:8000/cookie-text --cookie "q=test"            # a cookie
./build/cyberscan --url http://127.0.0.1:8000/contact --forms --cookie "login=secret123"    # every form on the page
```

`--forms` really submits the forms, many times. Do not use it where a form sends or deletes something you care about.

Run it from the project folder, or point `--probes` at `payloads/xss.txt`. `--help` lists every option.

| Exit code | Meaning |
| --- | --- |
| 0 | Everything was tested and nothing was found |
| 1 | At least one vulnerable input |
| 2 | Bad arguments, or a scan that could not test everything |

A result is `VULNERABLE`, `NO FINDING` or `ERROR`. Nothing is ever called safe: a scanner can prove a bug, not its absence.

## How it works

```text
main -> find forms -> plan requests -> bounded queue -> worker threads -> detector -> report
                                                             |
                                             rate limit, retries, libcurl client
```

| Folder | Contents |
| --- | --- |
| `include/cyberscan/` | The contracts between the parts |
| `src/` | Their implementations and the command line |
| `payloads/xss.txt` | The test strings, with a note on where each one works |
| `tests/` | Unit tests, a labelled test site, and tests of the finished program |
| `bench/` | Accuracy and speed measurements, and the comparison with Dalfox |

- **Inputs:** every value sent to the page is one entry in a list, whatever its kind. Each request replaces one of them and
  leaves the others as they were, so hidden fields and login cookies keep working.
- **Scope:** any host other than this computer must be named with `--allow-host`. That includes the addresses of forms.
  Redirects are not followed.
- **Load:** five requests per second by default, shared by all threads.
- **Failures:** timeouts, refused connections, HTTP 429 and 503 are retried twice with growing delays. After ten failures
  in a row the site is treated as down.
- **Hostile pages:** pages over 2 MB, and pages that nest tags so deeply that parsing would take minutes, are errors. A page
  cannot make the scanner plan an unlimited number of requests: forms are capped at 50 per page and 200 fields each.
- **Report:** `--output` writes one JSON line per request and a summary. It shows the input that was tested, but not the
  other headers and cookies, which may hold a login. Requests answered, failed and skipped must add up
  to the number planned, or the scan ends with an error.

## Results

### OWASP Benchmark

The 455 XSS cases of [OWASP Benchmark](https://owasp.org/www-project-benchmark/) 1.2 (commit `86d670f`): 246 real bugs and
209 safe pages, written by others. [Dalfox](https://github.com/hahwul/dalfox) is a well-known XSS scanner.

| | This scanner, first run | This scanner, now | Dalfox 3.3.0 |
| --- | --- | --- | --- |
| Real bugs found | 218 of 246 | 246 of 246 | 209 of 246 |
| False alarms | 0 of 209 | 0 of 209 | 0 of 209 |
| Score (bugs found % - false alarms %) | 88.6 | 100.0 | 85.0 |
| Requests sent | 13,139 | 13,139 | 104,443 |

How to read this:

- **88.6 is the fairer guess for pages the scanner has not seen.** All 28 misses in the first run were pages that drop or
  replace the last character of the input. The test strings now go on past the part that matters, which fixed them all.
- `--names` was added because 54 of the cases put the input in the name of a form field. Without it the score is 86.6. Dalfox
  does not test names; on the other 401 cases it finds 209 of 213 bugs and this scanner finds all 213.
- Dalfox ran with its default settings, minus guessing extra parameter names, and only findings it calls verified count.
- The Benchmark's pages are small and simple, with no login and no firewall. Real sites are harder.

To repeat it, start the Benchmark as its own README explains, then run:

```bash
python3 bench/compare.py build/cyberscan --owasp path/to/BenchmarkJava --dalfox path/to/dalfox
```

### Local test site

26 labelled pages in `tests/fixtures/server.py` that take their input from the URL:

| | First version | This version | Dalfox 3.3.0 |
| --- | --- | --- | --- |
| Real bugs found | 13 of 13 | 11 of 13 | 13 of 13 |
| False alarms on safe pages | 10 of 13 | 0 of 13 | 0 of 13 |

The first version found every bug because it reported nearly every page, safe or not. The two bugs this version misses need a
scanner that reads JavaScript, which Dalfox does. On 8 more pages, for forms, field names, headers and cookies, this version
finds 4 of 4 bugs with no false alarms. These pages were written alongside the scanner, so they show only that it behaves as
designed.

### Speed

| Threads | 70 requests, 100 ms each | Speed-up |
| --- | --- | --- |
| 1 | 10.04 s | 1.0x |
| 4 | 2.55 s | 3.9x |
| 16 | 0.68 s | 14.7x |

Measured with `python3 bench/run_bench.py build/cyberscan`.

## Checks

The tests also run with checks for memory errors (`-DCYBERSCAN_SANITIZE=address,undefined`) and data races
(`-DCYBERSCAN_SANITIZE=thread`). If the second stops with "unexpected memory mapping", put `setarch -R` before the build
and test commands.

## Limits

- Does not read JavaScript, so it misses input that breaks out of a quoted string inside a script or an event handler
  such as `onclick`.
- Does not run pages in a browser, so it cannot find DOM-based XSS. It does not look for stored XSS either.
- Sends form data in the ordinary format only: no JSON bodies and no file uploads.
- Does not log in or fetch fresh form tokens. Give it a login cookie with `--cookie`. A form whose token works only once
  will refuse all but the first request.
- A bug in a header or cookie is real, but harder to abuse than one in a URL, because an attacker cannot simply send a link.
- Does not take Content-Security-Policy into account.
