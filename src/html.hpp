// Small helpers around the Lexbor HTML parser, shared by the detector and the form finder.
#pragma once

#include <lexbor/html/html.h>

#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace cyberscan {

struct DocumentDeleter {
    void operator()(lxb_html_document_t* document) const { lxb_html_document_destroy(document); }
};
using Document = std::unique_ptr<lxb_html_document_t, DocumentDeleter>;

/// Parses a page as a browser would, mistakes included. Throws std::runtime_error if it cannot.
Document parse_html(const std::string& body);

/// The next node in reading order, or null after the last one below `root`. No recursion, so a
/// page with thousands of nested tags cannot overflow the stack.
lxb_dom_node_t* next_node(lxb_dom_node_t* node, const lxb_dom_node_t* root);

/// The node as an element, or null if it is text, a comment or something else.
lxb_dom_element_t* as_element(lxb_dom_node_t* node);

std::string_view view(const lxb_char_t* data, std::size_t length);
std::string_view tag_of(lxb_dom_element_t* element);

/// An attribute's value, or nothing if the element does not have it.
std::optional<std::string> attribute(lxb_dom_element_t* element, std::string_view name);

std::string lower(std::string_view text);

/// Browsers show a page as HTML only if its type says so. With no type they guess.
bool shown_as_html(const std::string& content_type);

}  // namespace cyberscan
