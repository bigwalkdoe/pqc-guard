; RSA key generation
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @func)
  arguments: (argument_list
    (selector_expression) @_rand
    (int_literal) @pqc_bits)
  (#eq? @pkg "rsa")
  (#eq? @func "GenerateKey")) @pqc.rsa.keygen
