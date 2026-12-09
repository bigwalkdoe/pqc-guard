; RSA key generation (OpenSSL C++)
(call_expression
  function: (identifier) @func
  arguments: (argument_list
    (number_literal) @pqc_bits)
  (#eq? @func "RSA_generate_key")) @pqc.rsa.keygen

; EVP_PKEY RSA (OpenSSL 3.x)
(call_expression
  function: (identifier) @func
  arguments: (argument_list
    (string_literal) @pqc_algo)
  (#eq? @func "EVP_PKEY_keygen_init")
  (#match? @pqc_algo "\"RSA\"")) @pqc.rsa.keygen

; ECDSA key generation (OpenSSL)
(call_expression
  function: (identifier) @func
  arguments: (argument_list
    (string_literal) @pqc_curve)
  (#eq? @func "EC_KEY_generate_key")
  (#match? @pqc_curve "\"prime256v1\"")) @pqc.ecdsa.keygen

; SHA-1 (OpenSSL / C++)
(call_expression
  function: (identifier) @func
  (#eq? @func "SHA1_Init")) @pqc.sha1