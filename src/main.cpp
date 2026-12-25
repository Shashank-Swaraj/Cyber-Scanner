// The command line: reads the arguments, checks the scope, runs the scan, sets the exit code.
#include <atomic>
#include <charconv>
#include <chrono>
#include <csignal>
#include <exception>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "cyberscan/scan_engine.hpp"
#include "forms.hpp"
#include "report.hpp"
#include "url.hpp"

namespace {

using namespace cyberscan;

constexpr int NOTHING_FOUND = 0;
constexpr int FOUND = 1;
constexpr int FAILED = 2;  // bad arguments, or a scan that could not test everything

constexpr std::string_view USAGE = R"(Usage: cyberscan --url <URL> [what to test] [options]

  --url URL            page to scan, for example "http://127.0.0.1:8000/search?q=test"

What to test, besides the parameters in the URL:
  --data FIELDS        send a POST request and test its fields, for example "name=a&city=b"
  --header HEADER      send and test a header, for example "Referer: test" (may be repeated)
  --cookie COOKIES     send and test cookies, for example "theme=dark; lang=en"
  --names              also test the names of the parameters and fields, not only their values
  --forms              also find the forms on the page and test them. This submits them for real,
                       many times, so do not use it on a page whose forms change or send something

Options:
  --allow-host HOST    confirm that you may scan HOST (needed unless it is this computer)
  --threads N          worker threads, 1 to 64 (default 8)
  --rate N             requests per second across all threads, 0 for no limit (default 5)
  --timeout SECONDS    time limit for each request, 1 to 120 (default 5)
  --probes FILE        test strings to send (default payloads/xss.txt)
  --output FILE        also write one JSON line per request to FILE
  --insecure           accept any HTTPS certificate, for test sites that made their own
  --help               show this text

Exit code: 0 nothing found, 1 vulnerable, 2 bad arguments or an incomplete scan.
Only scan sites you own or have written permission to test.
)";

struct Arguments {
    std::string url;
    std::string allowed_host;
    std::string probes = "payloads/xss.txt";
    std::string output;
    std::string data;
    std::string cookies;
    std::vector<std::string> headers;
    bool names = false;
    bool forms = false;
    ScanOptions scan;
    ClientOptions client;
    bool help = false;
};

/// A signal handler may only touch something this simple.
std::atomic<bool> stop_requested{false};
static_assert(std::atomic<bool>::is_always_lock_free);
extern "C" void on_interrupt(int) { stop_requested = true; }

template <typename Number>
Number number(std::string_view option, std::string_view text, Number low, Number high) {
    Number value{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    // Written this way round so that "nan" is refused as well.
    if (error != std::errc{} || end != text.data() + text.size() || !(value >= low && value <= high)) {
        std::ostringstream message;
        message << option << " must be a number from " << low << " to " << high;
        throw std::invalid_argument(message.str());
    }
    return value;
}

Arguments parse_arguments(int argc, char* argv[]) {
    Arguments arguments;
    for (int i = 1; i < argc; ++i) {
        const std::string_view option = argv[i];
        if (option == "--help") {
            arguments.help = true;
            return arguments;
        }
        if (option == "--names" || option == "--forms" || option == "--insecure") {
            if (option == "--names") arguments.names = true;
            if (option == "--forms") arguments.forms = true;
            if (option == "--insecure") arguments.client.check_certificates = false;
            continue;
        }
        if (i + 1 >= argc) throw std::invalid_argument("unknown option, or its value is missing: " + std::string(option));
        const std::string_view value = argv[++i];
        if (option == "--url") arguments.url = value;
        else if (option == "--data") arguments.data = value;
        else if (option == "--header") arguments.headers.emplace_back(value);
        else if (option == "--cookie") arguments.cookies = value;
        else if (option == "--allow-host") arguments.allowed_host = value;
        else if (option == "--threads") arguments.scan.threads = number(option, value, 1, 64);
        else if (option == "--rate") arguments.scan.requests_per_second = number(option, value, 0.0, 10000.0);
        else if (option == "--timeout") arguments.client.timeout = std::chrono::seconds(number(option, value, 1, 120));
        else if (option == "--probes") arguments.probes = value;
        else if (option == "--output") arguments.output = value;
        else throw std::invalid_argument("unknown option: " + std::string(option));
    }
    if (arguments.url.empty()) throw std::invalid_argument("--url is required");
    return arguments;
}

bool in_scope(const Target& target, const std::string& allowed_host) {
    return target.host == "localhost" || target.host == "127.0.0.1" || target.host == "[::1]" || target.host == allowed_host;
}

void check_scope(const Target& target, const std::string& allowed_host) {
    if (in_scope(target, allowed_host)) return;
    throw std::invalid_argument("if you have permission to scan " + target.host + ", add: --allow-host " + target.host);
}

/// Fetches the page and returns its forms. Headers and cookies go along with each form, since the
/// site may need them, but they are tested only once, with the page itself.
std::vector<Target> forms_on(const Target& page, const Arguments& arguments) {
    Request request = build_request(page, page.inputs.size(), "");  // nothing replaced
    request.post = false;  // --data is for the tests; looking at a page is always a GET
    const FetchResult fetched = make_curl_client(arguments.client)->send(request);
    if (const auto* error = std::get_if<FetchError>(&fetched)) {
        throw std::runtime_error("could not fetch the page to look for forms: " + error->detail);
    }
    const auto& response = std::get<Response>(fetched);
    FoundForms found = find_forms(response, request.url);

    std::vector<Target> usable;
    for (Target& form : found.targets) {
        if (!in_scope(form, arguments.allowed_host)) {
            found.skipped.push_back("form to " + form.host + ": you have not allowed that host");
            continue;
        }
        for (Input input : page.inputs) {
            if (input.place != Place::Header && input.place != Place::Cookie) continue;
            input.tested = false;
            form.inputs.push_back(std::move(input));
        }
        std::cout << "Form: " << (form.post ? "POST " : "GET ") << escape(form.base) << '\n';
        usable.push_back(std::move(form));
    }
    for (const std::string& reason : found.skipped) std::cout << "Skipped a " << escape(reason) << '\n';
    if (usable.empty()) std::cout << "No forms to test on the page (HTTP " << response.status << ")\n";
    return usable;
}

std::string new_scan_id() {
    std::random_device random;
    std::string id;
    for (int i = 0; i < 12; ++i) id += "0123456789abcdef"[random() % 16];
    return id;
}

int run(const Arguments& arguments) {
    Target target = parse_target(arguments.url);
    check_scope(target, arguments.allowed_host);
    if (!arguments.data.empty()) add_form_fields(target, arguments.data);
    for (const std::string& header : arguments.headers) add_header(target, header);
    if (!arguments.cookies.empty()) add_cookies(target, arguments.cookies);

    std::ifstream probe_file(arguments.probes);
    if (!probe_file) throw std::invalid_argument("cannot read the probe file: " + arguments.probes);
    const std::vector<Probe> probes = load_probes(probe_file);

    std::vector<Target> targets;
    if (arguments.forms) targets = forms_on(target, arguments);
    targets.insert(targets.begin(), target);
    std::vector<ScanJob> jobs;
    for (const Target& each : targets) {
        for (ScanJob& job : plan_jobs(each, probes, arguments.names)) jobs.push_back(std::move(job));
    }
    if (jobs.empty()) {
        throw std::invalid_argument("nothing to test: add a parameter to the URL, such as ?q=test, or use --data, --header, --cookie or --forms");
    }

    // Opened only now, so that a mistyped command cannot erase an earlier report.
    std::ofstream report;
    if (!arguments.output.empty()) {
        report.open(arguments.output);
        if (!report) throw std::invalid_argument("cannot write to: " + arguments.output);
    }

    const std::string scan_id = new_scan_id();
    std::cout << "Scan " << scan_id << ": " << jobs.size() << " requests to " << target.host << "\n\n";
    std::signal(SIGINT, on_interrupt);
    std::signal(SIGTERM, on_interrupt);

    const auto detector = make_html_detector();
    const ScanSummary summary = run_scan(
        jobs, arguments.scan, [&] { return make_curl_client(arguments.client); }, *detector,
        [&](const ScanResult& result) {
            print(std::cout, result);
            if (report.is_open()) report << to_json(result, scan_id) << '\n';
        },
        stop_requested);

    print(std::cout, summary);
    if (report.is_open()) {
        report << to_json(summary, scan_id) << '\n';
        report.close();
        if (!report) std::cerr << "Warning: the report in " << arguments.output << " is incomplete\n";
    }
    if (!summary.accounted_for()) throw std::logic_error("some requests are unaccounted for; do not trust this scan");
    if (summary.vulnerable) return FOUND;
    if (summary.errors || summary.skipped) {
        std::cout << "Result:   incomplete. This does not mean the page is safe.\n";
        return FAILED;
    }
    return NOTHING_FOUND;
}

}  // namespace

int main(int argc, char* argv[]) {
    try {
        const Arguments arguments = parse_arguments(argc, argv);
        if (arguments.help) {
            std::cout << USAGE;
            return NOTHING_FOUND;
        }
        return run(arguments);
    } catch (const std::invalid_argument& error) {
        std::cerr << "Error: " << error.what() << "\nRun with --help to see the options.\n";
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
    }
    return FAILED;
}
