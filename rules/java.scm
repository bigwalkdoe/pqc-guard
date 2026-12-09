; RSA key generation (Java)
(method_invocation
  object: (identifier) @pkg
  name: (identifier) @func
  arguments: (argument_list
    (string_literal) @pqc_bits)
  (#eq? @pkg "KeyPairGenerator")
  (#eq? @func "getInstance")
  (#match? @pqc_bits "\"RSA\"")) @pqc.rsa.keygen

; ECDSA key generation (Java)
(method_invocation
  object: (identifier) @pkg
  name: (identifier) @func
  arguments: (argument_list
    (string_literal) @pqc_curve)
  (#eq? @pkg "KeyPairGenerator")
  (#eq? @func "getInstance")
  (#match? @pqc_curve "\"EC\"")) @pqc.ecdsa.keygen

; RSA cipher (Java)
(method_invocation
  object: (identifier) @pkg
  name: (identifier) @func
  arguments: (argument_list
    (string_literal) @pqc_algo)
  (#eq? @pkg "Cipher")
  (#eq? @func "getInstance")
  (#match? @pqc_algo "\"RSA")) @pqc.rsa.encrypt

; SHA-1 (Java)
(method_invocation
  object: (identifier) @pkg
  name: (identifier) @func
  arguments: (argument_list
    (string_literal) @pqc_algo)
  (#eq? @pkg "MessageDigest")
  (#eq? @func "getInstance")
  (#match? @pqc_algo "\"SHA-1\"")) @pqc.sha1