#include "forms.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <stdexcept>
#include <string_view>

#include "html.hpp"
#include "url.hpp"

namespace cyberscan {
namespace {

// Requests are planned in memory before any is sent, so a hostile page must not decide how many.
constexpr std::size_t MAX_FORMS = 50;
constexpr std::size_t MAX_FIELDS = 200;

std::string text_of(lxb_dom_node_t* node) {
    std::size_t length = 0;
    const lxb_char_t* data = lxb_dom_node_text_content(node, &length);  // freed with the document
    return std::string(view(data, length));
}

/// The option that is selected, or the first one if none is.
std::string chosen_option(lxb_dom_node_t* select) {
    std::string chosen;
    bool first = true;
    for (lxb_dom_node_t* node = select; node; node = next_node(node, select)) {
        lxb_dom_element_t* option = as_element(node);
        if (!option || tag_of(option) != "option") continue;
        const bool selected = attribute(option, "selected").has_value();
        if (first || selected) chosen = attribute(option, "value").value_or(text_of(node));
        if (selected) break;
        first = false;
    }
    return chosen;
}

/// Adds the element to the form if it is a field that a browser would send.
void add_field(Target& form, lxb_dom_element_t* element, Place place) {
    const std::string_view tag = tag_of(element);
    const std::string name = attribute(element, "name").value_or("");
    if (name.empty() || attribute(element, "disabled")) return;

    std::string value;
    if (tag == "textarea") {
        value = text_of(lxb_dom_interface_node(element));
    } else if (tag == "select") {
        value = chosen_option(lxb_dom_interface_node(element));
    } else if (tag == "input" || tag == "button") {
        const std::string type = lower(attribute(element, "type").value_or(tag == "input" ? "text" : "submit"));
        static constexpr std::array<std::string_view, 4> NEVER_SENT{"button", "reset", "image", "file"};
        if (std::find(NEVER_SENT.begin(), NEVER_SENT.end(), type) != NEVER_SENT.end()) return;
        value = attribute(element, "value").value_or(type == "checkbox" || type == "radio" ? "on" : "");
    } else {
        return;
    }

    // One value per name is enough. It also picks one of several radio or submit buttons.
    const std::string encoded = percent_encode(name);
    const auto same_name = [&](const Input& input) { return input.place == place && input.name == encoded; };
    if (std::any_of(form.inputs.begin(), form.inputs.end(), same_name)) return;
    form.inputs.push_back({place, encoded, percent_encode(value.empty() ? "test" : value)});
}

}  // namespace

FoundForms find_forms(const Response& page, const std::string& page_url) {
    FoundForms found;
    if (!shown_as_html(page.content_type)) return found;
    const Document document = parse_html(page.body);
    lxb_dom_node_t* root = lxb_dom_interface_node(document.get());

    std::vector<lxb_dom_node_t*> forms;
    std::map<std::string, std::vector<lxb_dom_element_t*>> elsewhere;  // fields that name their form, by its id
    std::string base = page_url;
    for (lxb_dom_node_t* node = root; node; node = next_node(node, root)) {
        lxb_dom_element_t* element = as_element(node);
        if (!element) continue;
        if (tag_of(element) == "form") forms.push_back(node);
        if (const auto id = attribute(element, "form")) elsewhere[*id].push_back(element);
        if (tag_of(element) == "base" && base == page_url) base = resolve(page_url, attribute(element, "href").value_or(""));
    }

    if (forms.size() > MAX_FORMS) {
        found.skipped.push_back("group of " + std::to_string(forms.size() - MAX_FORMS) + " forms: the page has too many");
        forms.resize(MAX_FORMS);
    }
    for (lxb_dom_node_t* node : forms) {
        lxb_dom_element_t* form = lxb_dom_interface_element(node);
        const std::string action = attribute(form, "action").value_or("");
        const std::string method = lower(attribute(form, "method").value_or("get"));
        const std::string encoding = lower(attribute(form, "enctype").value_or(""));
        const std::string label = "form to " + (action.empty() ? "this page" : action);

        if (method == "dialog") continue;  // closes a pop-up; nothing is sent
        const bool post = method == "post";
        if (post && (encoding == "multipart/form-data" || encoding == "text/plain")) {
            found.skipped.push_back(label + ": " + encoding + " is not supported");
            continue;
        }
        Target target;
        try {
            // A form without an address goes to the page itself, whatever <base> says.
            target = parse_target(action.empty() ? page_url : resolve(base, action));
        } catch (const std::invalid_argument&) {
            found.skipped.push_back(label + ": not a web address");
            continue;
        }
        target.post = post;
        if (!post) target.inputs.clear();  // a GET form replaces the address's own parameters

        const Place place = post ? Place::Form : Place::Query;
        for (lxb_dom_node_t* inside = node; inside && target.inputs.size() <= MAX_FIELDS; inside = next_node(inside, node)) {
            lxb_dom_element_t* element = as_element(inside);
            if (element && !attribute(element, "form")) add_field(target, element, place);
        }
        const std::string id = attribute(form, "id").value_or("");
        if (const auto named = elsewhere.find(id); !id.empty() && named != elsewhere.end()) {
            for (lxb_dom_element_t* element : named->second) {
                if (target.inputs.size() <= MAX_FIELDS) add_field(target, element, place);
            }
        }
        if (target.inputs.empty()) found.skipped.push_back(label + ": it has no fields");
        else if (target.inputs.size() > MAX_FIELDS) found.skipped.push_back(label + ": it has too many fields");
        else found.targets.push_back(std::move(target));
    }
    return found;
}

}  // namespace cyberscan
