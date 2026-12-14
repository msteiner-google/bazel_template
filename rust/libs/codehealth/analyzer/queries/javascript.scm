; JavaScript / JSX capture pack for codehealth

[
  (function_declaration)
  (method_definition)
  (arrow_function)
  (function_expression)
] @function

[
  (if_statement)
  (for_statement)
  (for_in_statement)
  (while_statement)
  (do_statement)
  (switch_statement)
  (switch_case)
  (catch_clause)
  (ternary_expression)
] @branch

[
  (if_statement)
  (for_statement)
  (for_in_statement)
  (while_statement)
  (do_statement)
  (switch_statement)
  (catch_clause)
  (ternary_expression)
  (arrow_function)
] @nesting

(binary_expression
  operator: ["&&" "||" "??"]) @boolean_op

(import_statement) @import
(export_statement
  declaration: [
    (function_declaration name: (identifier) @export)
    (class_declaration name: (identifier) @export)
    (lexical_declaration (variable_declarator name: (identifier) @export))
  ])

; Assertions (M10)
(call_expression
  function: (identifier) @_fn
  (#match? @_fn "^(expect|assert)($|[A-Z_])")) @assertion
(call_expression
  function: (member_expression object: (identifier) @_obj)
  (#eq? @_obj "assert")) @assertion
(call_expression
  function: (member_expression property: (property_identifier) @_prop)
  (#match? @_prop "^(expect|assert)($|[A-Z_])")) @assertion

; Agentic stubs (M12)
(throw_statement
  (new_expression
    arguments: (arguments (string (string_fragment) @_msg)))
  (#match? @_msg "(?i)not.?implemented|unimplemented|todo")) @stub
(throw_statement
  (new_expression
    arguments: (arguments (template_string (string_fragment) @_msg)))
  (#match? @_msg "(?i)not.?implemented|unimplemented|todo")) @stub
(throw_statement
  (call_expression
    arguments: (arguments (string (string_fragment) @_msg)))
  (#match? @_msg "(?i)not.?implemented|unimplemented|todo")) @stub
(throw_statement
  (call_expression
    arguments: (arguments (template_string (string_fragment) @_msg)))
  (#match? @_msg "(?i)not.?implemented|unimplemented|todo")) @stub
(throw_statement
  (new_expression
    constructor: (identifier) @_ctor)
  (#eq? @_ctor "NotImplementedError")) @stub

; Silent failures (M13): empty catch {} (filtered in ast_engine)
(catch_clause) @silent_failure_candidate

(comment) @comment
(statement_block) @block_unit
