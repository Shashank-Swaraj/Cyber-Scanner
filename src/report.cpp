#include "report.hpp"

#include <ostream>
#include <sstream>

namespace cyberscan {

std::string_view to_string(Verdict verdict) {
    switch (verdict) {
        case Verdict::Vulnerable: return "VULNERABLE";
        case Verdict::NoFinding: return "NO FINDING";
        case Verdict::Error: break;
    }
    return "ERROR";
}

std::string describe_place(const ScanJob& job) {
    std::string place;
    switch (job.place) {
        case Place::Query: place = "query"; break;
        case Place::Form: place = "form"; break;
        case Place::Header: place = "header"; break;
        case Place::Cookie: place = "cookie"; break;
    }
    return job.in_name ? place + " name" : place;
}

std::string escape(std::string_view text) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(text.size());
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if (c == '"' || c == '\\') {
            out += '\\';
            out += c;
        } else if (byte < 0x20 || byte > 0x7E) {
            out += "\\u00";
            out += HEX[byte >> 4];
            out += HEX[byte & 0x0F];
        } else {
            out += c;
        }
    }
    return out;
}

std::string to_json(const ScanResult& result, std::string_view scan_id) {
    std::ostringstream out;
    out << R"({"type":"request","scan_id":")" << escape(scan_id) << R"(","verdict":")" << to_string(result.verdict)
        << R"(","method":")" << (result.job.request.post ? "POST" : "GET") << R"(","place":")" << describe_place(result.job)
        << R"(","parameter":")" << escape(result.job.parameter) << R"(","probe":")" << escape(result.job.probe)
        << R"(","status":)" << result.status << R"(,"attempts":)" << result.attempts << R"(,"latency_ms":)"
        << result.latency.count() << R"(,"reflected":)" << (result.reflected ? "true" : "false") << R"(,"evidence":")"
        << escape(result.evidence) << R"(","sent":")" << escape(result.job.sent) << R"(","url":")"
        << escape(result.job.request.url) << R"("})";
    return out.str();
}

std::string to_json(const ScanSummary& summary, std::string_view scan_id) {
    std::ostringstream out;
    out << R"({"type":"summary","scan_id":")" << escape(scan_id) << R"(","planned":)" << summary.planned
        << R"(,"succeeded":)" << summary.succeeded << R"(,"errors":)" << summary.errors << R"(,"skipped":)"
        << summary.skipped << R"(,"retries":)" << summary.retries << R"(,"vulnerable":)" << summary.vulnerable
        << R"(,"reflected":)" << summary.reflected << R"(,"not_ok":)" << summary.not_ok << R"(,"p50_ms":)"
        << summary.p50.count() << R"(,"p95_ms":)" << summary.p95.count() << R"(,"elapsed_ms":)"
        << summary.elapsed.count() << "}";
    return out.str();
}

void print(std::ostream& out, const ScanResult& result) {
    const ScanJob& job = result.job;
    out << '[' << to_string(result.verdict) << "] " << escape(job.parameter) << " (" << describe_place(job) << ") / " << escape(job.probe);
    if (result.status) out << "  HTTP " << result.status << "  " << result.latency.count() << " ms";
    out << "  " << escape(result.evidence) << '\n';
    if (result.verdict != Verdict::Vulnerable) return;
    out << "    " << (job.request.post ? "POST " : "GET ") << escape(job.request.url) << '\n';
    // The URL shows a query input already. Only the tested input is shown for the others, so that
    // a login cookie sent along with it does not end up in a report.
    if (job.place != Place::Query) out << "    with this " << describe_place(job) << ": " << escape(job.sent) << '\n';
}

void print(std::ostream& out, const ScanSummary& summary) {
    out << "\nRequests: " << summary.planned << " planned, " << summary.succeeded << " answered, " << summary.errors
        << " failed, " << summary.skipped << " skipped, " << summary.retries << " retries\n"
        << "Findings: " << summary.vulnerable << " vulnerable; input came back in " << summary.reflected << " replies\n"
        << "Time:     " << summary.elapsed.count() << " ms in total, reply time p50 " << summary.p50.count() << " ms, p95 "
        << summary.p95.count() << " ms\n";
    if (summary.not_ok) {
        out << "Note:     " << summary.not_ok << " replies were redirects or error pages, so the page you meant may not have been tested\n";
    }
}

}  // namespace cyberscan
