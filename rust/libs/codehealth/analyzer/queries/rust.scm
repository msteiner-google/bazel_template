; Rust capture pack for codehealth

(function_item) @function

[
  (if_expression)
  (for_expression)
  (while_expression)
  (loop_expression)
  (match_expression)
  (match_arm)
] @branch

[
  (if_expression)
  (for_expression)
  (while_expression)
  (loop_expression)
  (match_expression)
  (closure_expression)
] @nesting

(binary_expression
  operator: ["&&" "||"]) @boolean_op

[
  (use_declaration)
  (extern_crate_declaration)
  (mod_item !body)
] @import

(function_item
  (visibility_modifier)
  name: (identifier) @export)
(struct_item
  (visibility_modifier)
  name: (type_identifier) @export)
(enum_item
  (visibility_modifier)
  name: (type_identifier) @export)
(trait_item
  (visibility_modifier)
  name: (type_identifier) @export)
(type_item
  (visibility_modifier)
  name: (type_identifier) @export)

(attribute_item) @di_annotation

; Assertions (M10)
(macro_invocation
  macro: (identifier) @_m
  (#match? @_m "^(debug_)?assert")) @assertion
(macro_invocation
  macro: (scoped_identifier name: (identifier) @_m)
  (#match? @_m "^(debug_)?assert")) @assertion

; Agentic stubs (M12): todo!() / unimplemented!()
(macro_invocation
  macro: (identifier) @_m
  (#match? @_m "^(todo|unimplemented)$")) @stub
(macro_invocation
  macro: (scoped_identifier name: (identifier) @_m)
  (#match? @_m "^(todo|unimplemented)$")) @stub

; Silent failures (M13): catch-all Err(_) => {} (filtered in ast_engine)
(match_arm) @silent_failure_candidate

[
  (line_comment)
  (block_comment)
] @comment

(block) @block_unit

; Agent tools (M12)
(call_expression
  function: [
    (scoped_identifier) @_fn
    (generic_function function: (scoped_identifier) @_fn)
  ]
  (#match? @_fn "(?:^|::)(?:FunctionTool|AgentTool)::new$")) @agent_tool_call

(impl_item
  trait: [
    (type_identifier) @_trait
    (scoped_type_identifier name: (type_identifier) @_trait)
    (generic_type
      type: [
        (type_identifier) @_trait
        (scoped_type_identifier name: (type_identifier) @_trait)
      ])
  ]
  (#match? @_trait "^(?:Tool|AgentTool)$")) @agent_tool_impl
