#pragma once

#include <iosfwd>
#include <string>
#include <string_view>

#include "cyberscan/scan_engine.hpp"
#include "cyberscan/types.hpp"

namespace cyberscan {

std::string_view to_string(Verdict verdict);

/// Which part of the request was tested, such as "query", "form name" or "header".
std::string describe_place(const ScanJob& job);

/// Text as a JSON string body. Bytes outside plain ASCII are written as \u00XX, so the output is
/// always valid JSON and cannot send control codes to a terminal, whatever a server replied.
std::string escape(std::string_view text);

/// One line of JSON per request, and one for the whole scan.
std::string to_json(const ScanResult& result, std::string_view scan_id);
std::string to_json(const ScanSummary& summary, std::string_view scan_id);

/// The same for people.
void print(std::ostream& out, const ScanResult& result);
void print(std::ostream& out, const ScanSummary& summary);

}  // namespace cyberscan
