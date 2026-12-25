#pragma once

#include <string>
#include <vector>

#include "cyberscan/types.hpp"

namespace cyberscan {

struct FoundForms {
    std::vector<Target> targets;
    std::vector<std::string> skipped;  // forms that cannot be tested, each with the reason
};

/// Every form on a page, filled in as a visitor might send it: values already in the form are
/// kept (hidden ones too) and empty fields get "test".
FoundForms find_forms(const Response& page, const std::string& page_url);

}  // namespace cyberscan
