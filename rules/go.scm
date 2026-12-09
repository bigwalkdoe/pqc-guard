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

; RSA encryption
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @func)
  (#eq? @pkg "rsa")
  (#any-of? @func "EncryptOAEP" "EncryptPKCS1v15")) @pqc.rsa.encrypt

; RSA signing
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @func)
  (#eq? @pkg "rsa")
  (#any-of? @func "SignPKCS1v15" "SignPSS")) @pqc.rsa.sign

; ECDSA key generation, with curve
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @func)
  arguments: (argument_list
    (call_expression
      function: (selector_expression
        operand: (identifier) @_curve_pkg
        field: (field_identifier) @pqc_curve)))
  (#eq? @pkg "ecdsa")
  (#eq? @func "GenerateKey")
  (#eq? @_curve_pkg "elliptic")) @pqc.ecdsa.keygen

; ECDSA signing
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @func)
  (#eq? @pkg "ecdsa")
  (#any-of? @func "SignASN1" "Sign")) @pqc.ecdsa.sign

; ECDH key generation, with curve
(call_expression
  function: (selector_expression
    operand: (call_expression
      function: (selector_expression
        operand: (identifier) @_ecdh_pkg
        field: (field_identifier) @pqc_curve))
    field: (field_identifier) @func)
  (#eq? @_ecdh_pkg "ecdh")
  (#eq? @func "GenerateKey")
  (#any-of? @pqc_curve "P256" "P384" "P521" "X25519")) @pqc.ecdh.keygen

; DSA key generation
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @func)
  (#eq? @pkg "dsa")
  (#eq? @func "GenerateKey")) @pqc.dsa.keygen

; TLS config with explicit classical curves
(composite_literal
  type: (qualified_type
    package: (package_identifier) @pkg
    name: (type_identifier) @type)
  body: (literal_value
    (keyed_element
      key: (literal_element
        (identifier) @key)))
  (#eq? @pkg "tls")
  (#eq? @type "Config")
  (#eq? @key "CurvePreferences")) @pqc.tls.classical

; EdDSA key generation
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @func)
  (#eq? @pkg "ed25519")
  (#eq? @func "GenerateKey")) @pqc.eddsa.keygen

; SHA-1
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @func)
  (#eq? @pkg "sha1")
  (#any-of? @func "New" "Sum")) @pqc.sha1
