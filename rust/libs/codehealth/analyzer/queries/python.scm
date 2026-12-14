; Python capture pack for codehealth

(function_definition) @function

; Cognitive & McCabe branch points
[
  (if_statement)
  (elif_clause)
  (for_statement)
  (while_statement)
  (except_clause)
  (conditional_expression)
  (match_statement)
  (case_clause)
] @branch
(list_comprehension (if_clause) @branch)
(set_comprehension (if_clause) @branch)
(dictionary_comprehension (if_clause) @branch)
(generator_expression (if_clause) @branch)

; Nesting-incrementing structures (Campbell 2018)
[
  (if_statement)
  (for_statement)
  (while_statement)
  (except_clause)
  (conditional_expression)
  (match_statement)
  (lambda)
] @nesting

(boolean_operator) @boolean_op

; Imports & module exports
[
  (import_statement)
  (import_from_statement)
] @import

(module
  [
    (function_definition name: (identifier) @export)
    (class_definition name: (identifier) @export)
    (decorated_definition
      definition: (function_definition name: (identifier) @export))
    (decorated_definition
      definition: (class_definition name: (identifier) @export))
  ])

; Framework / DI decorators
(decorator) @di_annotation

; Assertions (M10)
(assert_statement) @assertion
(call
  function: (attribute attribute: (identifier) @_meth)
  (#match? @_meth "^assert")) @assertion
(call
  function: (identifier) @_fn
  (#match? @_fn "^assert_")) @assertion
(call
  function: (attribute
    object: (identifier) @_obj
    attribute: (identifier) @_meth)
  (#eq? @_obj "pytest")
  (#match? @_meth "^(raises|warns|fail)$")) @assertion

; Agentic stubs (M12)
(raise_statement
  (call function: (identifier) @_err)
  (#eq? @_err "NotImplementedError")) @stub_candidate
(raise_statement
  (identifier) @_err
  (#eq? @_err "NotImplementedError")) @stub_candidate
(raise_statement
  (call function: (attribute attribute: (identifier) @_err))
  (#eq? @_err "NotImplementedError")) @stub_candidate
(raise_statement
  (attribute attribute: (identifier) @_err)
  (#eq? @_err "NotImplementedError")) @stub_candidate

; Silent failures (M13): bare except: pass or except Exception: pass / ...
(except_clause
  (block
    .
    (pass_statement)
    .)) @silent_failure_candidate
(except_clause
  (block
    .
    (ellipsis)
    .)) @silent_failure_candidate

; Comments (for SATD M12 & # type: ignore M13)
(comment) @comment

; Statement blocks for clone normalization (M3)
(block) @block_unit
