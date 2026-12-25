#include "html.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace cyberscan {
namespace {

// The parser looks through all open tags for each new one, so a page of 80,000 nested tags would
// keep a thread busy for ten seconds, out of reach of the timeout and Ctrl+C. Real pages stay far
// below these limits; browsers themselves stop nesting at about 500.
constexpr std::size_t MAX_OPEN_TAGS = 1000;
constexpr std::size_t MAX_OPEN_STYLES = 100;  // unclosed <b>, <font> and such, copied into every new paragraph
constexpr std::size_t PIECE = 4096;           // bytes parsed between two looks at the limits

void check(lxb_status_t status) {
    if (status != LXB_STATUS_OK) throw std::runtime_error("the page could not be parsed");
}

}  // namespace

Document parse_html(const std::string& body) {
    Document document(lxb_html_document_create());
    if (!document) throw std::runtime_error("HTML parser: out of memory");
    check(lxb_html_document_parse_chunk_begin(document.get()));
    const lxb_html_tree_t* tree = static_cast<lxb_html_parser_t*>(document->dom_document.parser)->tree;

    const auto* html = reinterpret_cast<const lxb_char_t*>(body.data());
    for (std::size_t at = 0; at < body.size(); at += PIECE) {
        check(lxb_html_document_parse_chunk(document.get(), html + at, std::min(PIECE, body.size() - at)));
        if (tree->open_elements->length > MAX_OPEN_TAGS || tree->active_formatting->length > MAX_OPEN_STYLES) {
            throw std::runtime_error("the page nests its tags too deeply to be checked");
        }
    }
    check(lxb_html_document_parse_chunk_end(document.get()));
    return document;
}

lxb_dom_node_t* next_node(lxb_dom_node_t* node, const lxb_dom_node_t* root) {
    if (node->first_child) return node->first_child;
    while (node != root && !node->next) node = node->parent;
    return node == root ? nullptr : node->next;
}

lxb_dom_element_t* as_element(lxb_dom_node_t* node) {
    return node->type == LXB_DOM_NODE_TYPE_ELEMENT ? lxb_dom_interface_element(node) : nullptr;
}

std::string_view view(const lxb_char_t* data, std::size_t length) {
    return data ? std::string_view(reinterpret_cast<const char*>(data), length) : std::string_view();
}

std::string_view tag_of(lxb_dom_element_t* element) {
    std::size_t length = 0;
    const lxb_char_t* data = lxb_dom_element_local_name(element, &length);
    return view(data, length);
}

std::optional<std::string> attribute(lxb_dom_element_t* element, std::string_view name) {
    lxb_dom_attr_t* found = lxb_dom_element_attr_by_name(element, reinterpret_cast<const lxb_char_t*>(name.data()), name.size());
    if (!found) return std::nullopt;
    std::size_t length = 0;
    const lxb_char_t* data = lxb_dom_attr_value(found, &length);
    return std::string(view(data, length));
}

std::string lower(std::string_view text) {
    std::string out(text);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

bool shown_as_html(const std::string& content_type) {
    const std::string type = lower(content_type);
    return type.empty() || type.starts_with("text/html") || type.starts_with("application/xhtml+xml");
}

}  // namespace cyberscan
