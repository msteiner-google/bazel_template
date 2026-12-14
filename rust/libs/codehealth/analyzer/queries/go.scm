; Go capture pack for codehealth

[
  (function_declaration)
  (method_declaration)
] @function

[
  (if_statement)
  (for_statement)
  (expression_switch_statement)
  (type_switch_statement)
  (select_statement)
  (expression_case)
  (type_case)
  (communication_case)
] @branch

[
  (if_statement)
  (for_statement)
  (expression_switch_statement)
  (type_switch_statement)
  (select_statement)
  (func_literal)
] @nesting

(binary_expression
  operator: ["&&" "||"]) @boolean_op

(import_spec) @import

(function_declaration name: (identifier) @export)
(method_declaration name: (field_identifier) @export)
(type_spec name: (type_identifier) @export)

; Assertions (M10): testing handle t/b/f/tb methods & testify assert/require
(call_expression
  function: (selector_expression
    operand: (identifier) @_recv
    field: (field_identifier) @_f)
  (#match? @_recv "^(t|b|f|tb)$")
  (#match? @_f "^(Error|Errorf|Fatal|Fatalf|Fail|FailNow)$")) @assertion
(call_expression
  function: (selector_expression
    operand: (identifier) @_recv)
  (#match? @_recv "^(assert|require|is)$")) @assertion
(call_expression
  function: (selector_expression field: (field_identifier) @_f)
  (#match? @_f "^(Assert|Require|NoError|ErrorIs|ErrorAs|EqualValues|JSONEq|NotEqual|ElementsMatch)$")) @assertion

; Agentic stubs (M12): panic("not implemented" | "unimplemented" | "todo")
(call_expression
  function: (identifier) @_fn
  arguments: (argument_list (interpreted_string_literal (interpreted_string_literal_content) @_msg))
  (#eq? @_fn "panic")
  (#match? @_msg "(?i)not.?implemented|unimplemented|todo")) @stub
(call_expression
  function: (identifier) @_fn
  arguments: (argument_list (raw_string_literal (raw_string_literal_content) @_msg))
  (#eq? @_fn "panic")
  (#match? @_msg "(?i)not.?implemented|unimplemented|todo")) @stub

; Silent failures (M13): blank-identifier assignment discarding error return
(assignment_statement
  left: (expression_list (identifier) @_blank)
  (#eq? @_blank "_")) @silent_failure_candidate
(short_var_declaration
  left: (expression_list (identifier) @_blank)
  (#eq? @_blank "_")) @silent_failure_candidate

(comment) @comment
(block) @block_unit
