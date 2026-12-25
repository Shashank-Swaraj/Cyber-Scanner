// Plain data shared by every part of the scanner. No behaviour lives here.
#pragma once

#include <chrono>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace cyberscan {

/// A reply from the server, whatever its status code.
struct Response {
    long status = 0;
    std::string content_type;
    std::string body;
    std::chrono::milliseconds latency{0};
};

enum class FetchErrorKind { BadUrl, Connect, Timeout, TooLarge, Other };

struct FetchError {
    FetchErrorKind kind = FetchErrorKind::Other;
    std::string detail;
};

/// Exactly one of the two, so a failed request can never pass as an empty page.
using FetchResult = std::variant<Response, FetchError>;

/// How an input travels to the server.
enum class Place { Query, Form, Header, Cookie };

/// One value the server reads from us. Query and form fields are kept percent-encoded, as typed.
struct Input {
    Place place = Place::Query;
    std::string name;
    std::string value;
    bool tested = true;  // false: sent with every request, but left as it is
};

/// A page to scan: its address without the query, and everything that is sent to it.
struct Target {
    std::string base;
    std::string host;
    bool post = false;
    std::vector<Input> inputs;
};

/// One HTTP request, ready to send. The URL and the body are already percent-encoded.
struct Request {
    std::string url;
    bool post = false;
    std::string body;
    std::vector<std::pair<std::string, std::string>> headers;
};

/// A test string. "{m}" in the pattern is replaced by a marker that is unique to each request.
struct Probe {
    std::string name;
    std::string pattern;
};

/// One request to make, and what it tests.
struct ScanJob {
    Request request;
    Place place = Place::Query;
    std::string parameter;
    std::string probe;
    std::string marker;
    std::string sent;      // the test string, before any encoding
    bool in_name = false;  // the test string replaced the input's name instead of its value
};

/// NoFinding is deliberately not called "safe": a scanner can prove a bug, never its absence.
enum class Verdict { Vulnerable, NoFinding, Error };

struct ScanResult {
    ScanJob job;
    Verdict verdict = Verdict::Error;  // forgetting to set it must never look like a pass
    std::string evidence;
    bool reflected = false;
    long status = 0;
    int attempts = 0;
    std::chrono::milliseconds latency{0};
};

}  // namespace cyberscan
