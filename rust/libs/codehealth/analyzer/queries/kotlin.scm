; Kotlin capture pack for codehealth (tree-sitter-kotlin-ng)

(function_declaration) @function

[
  (if_expression)
  (for_statement)
  (while_statement)
  (do_while_statement)
  (when_expression)
  (when_entry)
  (catch_block)
] @branch

[
  (if_expression)
  (for_statement)
  (while_statement)
  (do_while_statement)
  (when_expression)
  (catch_block)
  (lambda_literal)
] @nesting

(binary_expression
  operator: ["&&" "||" "?:"]) @boolean_op

(import) @import

(class_declaration (identifier) @export)
(object_declaration (identifier) @export)
(function_declaration (identifier) @export)

(annotation) @di_annotation
((member_modifier) @di_annotation
  (#eq? @di_annotation "override"))

; Assertions (M10)
(call_expression
  (identifier) @_fn
  (#match? @_fn "^(assert|check|require|expect|verify)")) @assertion
(call_expression
  (navigation_expression
    (identifier) @_fn)
  (#match? @_fn "^(assert|check|require|expect|verify)")) @assertion

; Agentic stubs (M12): Kotlin TODO(...) and throw NotImplementedError(...)
(call_expression
  (identifier) @_fn
  (#eq? @_fn "TODO")) @stub
(call_expression
  (identifier) @_exc
  (#match? @_exc "^(NotImplementedError|UnsupportedOperationException)$")) @stub

; Silent failures (M13): catch_block without statements
(catch_block) @silent_failure_candidate

[
  (line_comment)
  (block_comment)
] @comment

(function_body) @block_unit
