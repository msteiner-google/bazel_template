; C++ capture pack for codehealth

(function_definition) @function

; Cognitive & McCabe branch points
[
  (if_statement)
  (for_statement)
  (for_range_loop)
  (while_statement)
  (do_statement)
  (switch_statement)
  (case_statement)
  (catch_clause)
  (conditional_expression)
] @branch

; Nesting-incrementing structures (Campbell 2018)
[
  (if_statement)
  (for_statement)
  (for_range_loop)
  (while_statement)
  (do_statement)
  (switch_statement)
  (catch_clause)
  (conditional_expression)
  (lambda_expression)
] @nesting

(binary_expression
  operator: ["&&" "||" "and" "or"]) @boolean_op

(preproc_include) @import

; Exported types & free functions (definitions with bodies, not forward decls)
(class_specifier
  name: (type_identifier) @export
  body: (field_declaration_list))
(struct_specifier
  name: (type_identifier) @export
  body: (field_declaration_list))
(enum_specifier
  name: (type_identifier) @export
  body: (enumerator_list))
(function_definition
  declarator: (function_declarator
    declarator: (identifier) @export))
(function_definition
  declarator: (pointer_declarator
    declarator: (function_declarator
      declarator: (identifier) @export)))
(function_definition
  declarator: (reference_declarator
    (function_declarator
      declarator: (identifier) @export)))

; Assertions (M10): <cassert>, static_assert, GoogleTest, Abseil CHECK, Catch2, Boost
(static_assert_declaration) @assertion
(call_expression
  function: (identifier) @_fn
  (#match? @_fn "^(assert|ASSERT_|EXPECT_|CHECK|DCHECK|QCHECK|ABSL_CHECK|ABSL_DCHECK|ABSL_QCHECK|BOOST_CHECK|BOOST_REQUIRE|REQUIRE|TEST_CHECK)")) @assertion

; Agentic stubs (M12): throw ...("not implemented" | "unimplemented" | "todo")
(throw_statement
  (call_expression
    arguments: (argument_list (string_literal) @_msg))
  (#match? @_msg "(?i)not.?implemented|unimplemented|todo")) @stub
(throw_statement
  (compound_literal_expression
    value: (initializer_list (string_literal) @_msg))
  (#match? @_msg "(?i)not.?implemented|unimplemented|todo")) @stub

; Silent failures (M13): empty broad catch(...) / catch(std::exception&)
(catch_clause) @silent_failure_candidate

(comment) @comment

; Statement blocks for clone normalization (M3)
(compound_statement) @block_unit
