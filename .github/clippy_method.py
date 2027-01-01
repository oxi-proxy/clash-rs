"""Report Clippy unwrap/expect diagnostics at the method name for reviewdog."""

import json
import sys

import tree_sitter_rust
from tree_sitter import Language, Parser

parser = Parser(Language(tree_sitter_rust.language()))


def method_line(span):
    # Parse just the highlighted expression, including calls inside macros.
    source = "\n".join(
        line["text"][line["highlight_start"] - 1 : line["highlight_end"] - 1]
        for line in span["text"]
    ).encode()
    root = parser.parse(source + b";").root_node
    call = root.descendant_for_byte_range(0, len(source))
    function = call.child_by_field_name("function")
    if function and function.type == "field_expression":
        return span["line_start"] + function.child_by_field_name("field").start_point.row
    return span["line_start"]


for line in sys.stdin:
    record = json.loads(line)
    if record["reason"] != "compiler-message":
        continue
    message = record["message"]
    code = (message["code"] or {}).get("code")
    if code not in ("clippy::unwrap_used", "clippy::expect_used"):
        continue
    for span in message["spans"]:
        if span["is_primary"]:
            print(f'{span["file_name"]}:{method_line(span)}: warning: {message["message"]}')
