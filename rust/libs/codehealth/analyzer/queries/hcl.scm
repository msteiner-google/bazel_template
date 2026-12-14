; HCL / Terraform capture pack for codehealth
; Declarative IaC: excluded from imperative M1/M2/M13; evaluated on M3 clones,
; M7 module dependencies, M10 terraform test assertions, M11 IaC checks, M12 SATD.

(block) @block_unit
(comment) @comment

; Terraform module { source = "..." } and assert { ... } blocks
(block
  (identifier) @_kind
  (#eq? @_kind "module")) @import

(block
  (identifier) @_kind
  (#eq? @_kind "assert")) @assertion
