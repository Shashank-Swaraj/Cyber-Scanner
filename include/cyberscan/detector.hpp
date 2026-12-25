// Decides whether a page turned our input into code.
#pragma once

#include <memory>
#include <string>

#include "cyberscan/types.hpp"

namespace cyberscan {

struct Inspection {
    bool reflected = false;   // the marker came back somewhere in the page
    bool vulnerable = false;  // the page's structure changed because of it
    std::string evidence;
};

class Detector {
public:
    virtual ~Detector() = default;
    /// Must be safe to call from several threads at once.
    virtual Inspection inspect(const Response& response, const std::string& marker) const = 0;
};

/// Parses the page as a browser would and looks for a tag, an attribute or a javascript:
/// link that exists only because of our input. Text that merely looks dangerous is ignored.
std::unique_ptr<Detector> make_html_detector();

}  // namespace cyberscan
