#include <algorithm>
#include <array>
#include <string>
#include <string_view>
#include <utility>

#include "cyberscan/detector.hpp"
#include "html.hpp"

namespace cyberscan {
namespace {

/// Attributes whose javascript: address runs when the visitor follows or loads it.
bool runs_script_urls(std::string_view tag, std::string_view attribute) {
    static constexpr std::array<std::pair<std::string_view, std::string_view>, 6> PLACES{{{"a", "href"},
                                                                                         {"area", "href"},
                                                                                         {"iframe", "src"},
                                                                                         {"form", "action"},
                                                                                         {"button", "formaction"},
                                                                                         {"input", "formaction"}}};
    return std::find(PLACES.begin(), PLACES.end(), std::pair(tag, attribute)) != PLACES.end();
}

/// What our input created on this element, or an empty string.
std::string injected_into(lxb_dom_element_t* element, const std::string& marker) {
    const std::string tag(tag_of(element));
    if (tag == marker + "t") return "input became a new HTML tag";

    for (auto* attribute = lxb_dom_element_first_attribute(element); attribute;
         attribute = lxb_dom_element_next_attribute(attribute)) {
        std::size_t name_length = 0;
        std::size_t value_length = 0;
        const lxb_char_t* name_data = lxb_dom_attr_local_name(attribute, &name_length);
        const lxb_char_t* value_data = lxb_dom_attr_value(attribute, &value_length);
        const std::string_view name = view(name_data, name_length);
        std::string_view value = view(value_data, value_length);

        if (name == marker + "a") return "input became a new attribute on <" + tag + ">";
        while (!value.empty() && static_cast<unsigned char>(value.front()) <= ' ') value.remove_prefix(1);
        if (runs_script_urls(tag, name) && lower(value).starts_with("javascript:" + marker)) {
            return "input became a javascript: address in <" + tag + " " + std::string(name) + ">";
        }
    }
    return "";
}

class HtmlDetector final : public Detector {
public:
    Inspection inspect(const Response& response, const std::string& marker) const override {
        Inspection result;
        result.reflected = response.body.find(marker) != std::string::npos;
        if (!shown_as_html(response.content_type)) {
            result.evidence = "browsers do not show " + response.content_type + " as HTML";
            return result;
        }

        const Document document = parse_html(response.body);
        lxb_dom_node_t* root = lxb_dom_interface_node(document.get());
        for (lxb_dom_node_t* node = root; node; node = next_node(node, root)) {
            lxb_dom_element_t* element = as_element(node);
            if (!element) continue;
            result.evidence = injected_into(element, marker);
            if (!result.evidence.empty()) {
                result.vulnerable = true;
                result.reflected = true;
                return result;
            }
        }
        result.evidence = result.reflected ? "input came back, but stayed plain text" : "input did not come back";
        return result;
    }
};

}  // namespace

std::unique_ptr<Detector> make_html_detector() { return std::make_unique<HtmlDetector>(); }

}  // namespace cyberscan
