; Java capture pack for codehealth

[
  (method_declaration)
  (constructor_declaration)
] @function

[
  (if_statement)
  (for_statement)
  (enhanced_for_statement)
  (while_statement)
  (do_statement)
  (switch_expression)
  (switch_block_statement_group)
  (switch_rule)
  (catch_clause)
  (ternary_expression)
] @branch

[
  (if_statement)
  (for_statement)
  (enhanced_for_statement)
  (while_statement)
  (do_statement)
  (switch_expression)
  (catch_clause)
  (ternary_expression)
  (lambda_expression)
] @nesting

(binary_expression
  operator: ["&&" "||"]) @boolean_op

(import_declaration) @import

(class_declaration name: (identifier) @export)
(interface_declaration name: (identifier) @export)
(enum_declaration name: (identifier) @export)
(record_declaration name: (identifier) @export)
(method_declaration name: (identifier) @export)

; DI & framework annotations treated as reachable for M4
[
  (marker_annotation)
  (annotation)
] @di_annotation

; Assertions (M10)
(assert_statement) @assertion
(method_invocation
  name: (identifier) @_m
  (#match? @_m "^(assert|verify|expect)")) @assertion

; Agentic stubs (M12)
(throw_statement
  (object_creation_expression
    type: (type_identifier) @_exc)
  (#eq? @_exc "UnsupportedOperationException")) @stub_candidate
(throw_statement
  (object_creation_expression
    type: (scoped_type_identifier (type_identifier) @_exc))
  (#eq? @_exc "UnsupportedOperationException")) @stub_candidate
(throw_statement
  (object_creation_expression
    arguments: (argument_list (string_literal) @_msg))
  (#match? @_msg "(?i)not.?implemented|unimplemented|todo")) @stub

; Silent failures (M13): empty broad catch block (filtered in ast_engine)
(catch_clause) @silent_failure_candidate

[
  (line_comment)
  (block_comment)
] @comment

(block) @block_unit
