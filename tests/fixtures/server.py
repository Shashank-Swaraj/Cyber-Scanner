"""A small website with known XSS bugs and known safe pages. For local tests only.

Every page is labelled, so a scan's answers can be marked right or wrong.
Run it alone with:  python3 tests/fixtures/server.py 8000
"""
import html
import json
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, NamedTuple
from urllib.parse import parse_qs, quote, unquote, urlsplit


class Page(NamedTuple):
    vulnerable: bool
    why: str
    body: Callable[[str], str]
    content_type: str = "text/html; charset=utf-8"
    status: int = 200
    reads: str = "query"  # where the page takes its input from: see Handler.input_for


escape = html.escape  # escapes < > & and both kinds of quote

PAGES = {
    # ---- vulnerable ----
    "/text": Page(True, "pasted into the page (the old test.php)", lambda q: f"Search: {q}"),
    "/attr-double": Page(True, "inside a double-quoted attribute, only < and > escaped",
                         lambda q: f'<input value="{q.replace("<", "&lt;").replace(">", "&gt;")}">'),
    "/attr-single": Page(True, "inside a single-quoted attribute, single quotes forgotten",
                         lambda q: "<input value='" + escape(q, quote=False).replace('"', "&quot;") + "'>"),
    "/attr-unquoted": Page(True, "inside an attribute without quotes", lambda q: f"<input value={escape(q)}>"),
    "/script": Page(True, "inside a script, only quotes escaped",
                    lambda q: "<script>var q = '" + q.replace("\\", "\\\\").replace("'", "\\'") + "';</script>"),
    "/comment": Page(True, "inside a comment", lambda q: f"<!-- searched for {q} --><p>No results</p>"),
    "/textarea": Page(True, "inside a text box", lambda q: f"<textarea>{q}</textarea>"),
    "/title": Page(True, "inside the page title", lambda q: f"<title>{q}</title><p>Hello</p>"),
    "/link": Page(True, "escaped, but used as a link address", lambda q: f'<a href="{escape(q)}">Back</a>'),
    "/weak-filter": Page(True, "a filter that only removes script tags",
                         lambda q: "<p>" + re.sub(r"</?script[^>]*>", "", q, flags=re.I) + "</p>"),
    "/error-page": Page(True, "a 404 page that repeats the input", lambda q: f"<h1>Not found: {q}</h1>", status=404),
    "/js-string": Page(True, "inside a script, < escaped but quotes forgotten",
                       lambda q: "<script>var q = '" + q.replace("<", "\\u003c") + "';</script>"),
    "/onclick": Page(True, "escaped for HTML, but used as code in onclick",
                     lambda q: f"<button onclick=\"find('{escape(q)}')\">Go</button>"),
    # ---- safe ----
    "/safe-text": Page(False, "escaped", lambda q: f"<p>Search: {escape(q)}</p>"),
    "/safe-attr": Page(False, "escaped inside an attribute", lambda q: f'<input value="{escape(q)}">'),
    "/safe-quotes": Page(False, "raw quotes in plain text are harmless",
                         lambda q: f"<p>{escape(q, quote=False)}</p>"),
    "/safe-script": Page(False, "written into a script as proper JSON",
                         lambda q: "<script>var q = " + json.dumps(q).replace("<", "\\u003c") + ";</script>"),
    "/safe-textarea": Page(False, "escaped inside a text box", lambda q: f"<textarea>{escape(q)}</textarea>"),
    "/safe-comment": Page(False, "comment with < and > removed", lambda q: f"<!-- {re.sub('[<>]', '', q)} --><p>Hi</p>"),
    "/safe-link": Page(False, "only web addresses are used as links",
                       lambda q: f'<a href="{escape(q) if q.startswith("https://") else "/"}">Back</a>'),
    "/safe-link-param": Page(False, "encoded into another link", lambda q: f'<a href="/find?q={quote(q)}">Again</a>'),
    "/safe-number": Page(False, "only a number is accepted", lambda q: f"<p>Page {int(q) if q.isdigit() else 1}</p>"),
    "/json": Page(False, "a JSON reply, which browsers do not run", lambda q: json.dumps({"q": q}), "application/json"),
    "/plain": Page(False, "a plain text reply", lambda q: f"Search: {q}", "text/plain; charset=utf-8"),
    "/ordinary": Page(False, "ignores the input but has scripts of its own",
                      lambda q: "<script>alert('hi')</script><svg onload=draw()></svg><img src=a onerror=retry()>"),
    "/tutorial": Page(False, "ignores the input and explains XSS",
                      lambda q: "<p>Never print &lt;script&gt;alert(1)&lt;/script&gt; or javascript: links</p>"),
    # ---- input that does not come from the URL ----
    "/form-text": Page(True, "a form field, pasted into the page", lambda q: f"<p>Thanks, {q}</p>", reads="form"),
    "/form-names": Page(True, "the names of the form fields, pasted into the page", lambda q: f"<p>Got: {q}</p>", reads="form name"),
    "/header-text": Page(True, "the Referer header, pasted into the page", lambda q: f"<p>You came from {q}</p>", reads="header"),
    "/cookie-text": Page(True, "a cookie, pasted into the page", lambda q: f"<p>Theme: {q}</p>", reads="cookie"),
    "/safe-form-text": Page(False, "a form field, escaped", lambda q: f"<p>Thanks, {escape(q)}</p>", reads="form"),
    "/safe-form-names": Page(False, "the names of the form fields, escaped", lambda q: f"<p>Got: {escape(q)}</p>", reads="form name"),
    "/safe-header-text": Page(False, "the Referer header, escaped", lambda q: f"<p>From {escape(q)}</p>", reads="header"),
    "/safe-cookie-text": Page(False, "a cookie, escaped", lambda q: f"<p>Theme: {escape(q)}</p>", reads="cookie"),
}

# A page with forms. The second one works only with its hidden token and a login cookie.
CONTACT = """<h1>Contact</h1>
<form action="/safe-text"><input name="q"></form>
<form action="/send" method="post"><input type="hidden" name="token" value="t&amp;1"><textarea name="message"></textarea></form>
<form action="http://elsewhere.invalid/" method="post"><input name="q"></form>
<form action="/upload" method="post" enctype="multipart/form-data"><input name="q"></form>"""


def scan_arguments(site, path):
    """What to give the scanner to test one labelled page."""
    address = site + path
    return {
        "query": ["--url", address + "?q=test"],
        "form": ["--url", address, "--data", "q=test"],
        "form name": ["--url", address, "--data", "q=test", "--names"],
        "header": ["--url", address, "--header", "Referer: test"],
        "cookie": ["--url", address, "--cookie", "q=test"],
    }[PAGES[path].reads]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    counts: dict = {}
    lock = threading.Lock()

    def input_for(self, reads, query, form):
        if reads == "header":
            return self.headers.get("Referer", "")
        if reads == "cookie":
            return self.cookies().get("q", "")
        if reads == "form name":
            return ", ".join(form)
        return (form if reads == "form" else query).get("q", [""])[0]

    def cookies(self):
        pairs = (pair.strip().partition("=") for pair in self.headers.get("Cookie", "").split(";"))
        return {name: unquote(value) for name, _, value in pairs}

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        self.do_GET(parse_qs(body, keep_blank_values=True))

    def do_GET(self, form=None):
        address = urlsplit(self.path)
        form = form or {}
        query = parse_qs(address.query, keep_blank_values=True)
        value = query.get("q", [""])[0]
        with self.lock:
            hits = self.counts[address.path] = self.counts.get(address.path, 0) + 1

        page = PAGES.get(address.path)
        if page:
            self.reply(page.status, page.content_type, page.body(self.input_for(page.reads, query, form)))
        elif address.path == "/contact":
            self.reply(200, "text/html", CONTACT)
        elif address.path == "/cuts-the-end":
            self.reply(200, "text/html", f"<p>{value[:-1]}</p>")
        elif address.path == "/cuts-the-end-of-a-link":
            self.reply(200, "text/html", f'<a href="{escape(value[:-1])}">Back</a>')
        elif address.path == "/get-only":
            self.reply(200, "text/html", CONTACT if self.command == "GET" else "<p>No form here</p>")
        elif address.path == "/send":
            allowed = form.get("token") == ["t&1"] and self.cookies().get("login") == "secret123"
            self.reply(200 if allowed else 403, "text/html", f"<p>Sent: {form['message'][0]}</p>" if allowed else "<p>Denied</p>")
        elif address.path == "/slow":  # for the speed test
            time.sleep(0.1)
            self.reply(200, "text/html", "<p>done</p>")
        elif address.path == "/flaky":  # refuses every other request
            self.reply(503 if hits % 2 else 200, "text/html", f"<p>{escape(value)}</p>")
        elif address.path == "/huge":
            self.reply(200, "text/html", "x" * (3 * 1024 * 1024))
        elif address.path == "/hang":
            time.sleep(3)
            self.reply(200, "text/html", "late")
        elif address.path == "/redirect":
            self.reply(302, "text/html", "", {"Location": "/text?" + address.query})
        else:
            self.reply(404, "text/html", "<p>No such page</p>")

    def reply(self, status, content_type, body, headers=None):
        data = body.encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True  # the scanner gave up on us, as /huge and /hang expect

    def log_message(self, *_):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


def start(port=0, tls=None):
    """Starts the site in the background, on this computer only. Returns the server and its address.

    With an ssl.SSLContext in `tls` it uses HTTPS."""
    Handler.counts = {}
    server = Server(("127.0.0.1", port), Handler)
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}"


if __name__ == "__main__":
    running, url = start(int(sys.argv[1]) if len(sys.argv) > 1 else 8000)
    print(f"Test site on {url}. Pages: {', '.join(PAGES)}\nPress Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        running.shutdown()
