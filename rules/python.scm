; RSA key generation
(call
  function: (attribute) @fn
  (#match? @fn "\\.generate_private_key$")
  (#match? @fn "(^|\\.)rsa\\.")) @pqc.rsa.keygen

(call
  function: (attribute) @fn
  arguments: (argument_list
    (keyword_argument
      name: (identifier) @k
      value: (integer) @pqc_bits))
  (#match? @fn "\\.generate_private_key$")
  (#match? @fn "(^|\\.)rsa\\.")
  (#eq? @k "key_size")) @pqc.rsa.keygen

; ECDSA key generation
(call
  function: (attribute) @fn
  (#match? @fn "\\.generate_private_key$")
  (#match? @fn "(^|\\.)ec\\.")) @pqc.ecdsa.keygen

(call
  function: (attribute) @fn
  arguments: (argument_list
    (call
      function: (attribute) @pqc_curve))
  (#match? @fn "\\.generate_private_key$")
  (#match? @fn "(^|\\.)ec\\.")
  (#match? @pqc_curve "(^|\\.)SECP(256|384|521)R1$")) @pqc.ecdsa.keygen

; DSA key generation
(call
  function: (attribute) @fn
  (#match? @fn "\\.generate_private_key$")
  (#match? @fn "(^|\\.)dsa\\.")) @pqc.dsa.keygen

(call
  function: (attribute) @fn
  arguments: (argument_list
    (keyword_argument
      name: (identifier) @k
      value: (integer) @pqc_bits))
  (#match? @fn "\\.generate_private_key$")
  (#match? @fn "(^|\\.)dsa\\.")
  (#eq? @k "key_size")) @pqc.dsa.keygen

; DH parameter and key generation
(call
  function: (attribute) @fn
  (#match? @fn "\\.generate_(private_key|parameters)$")
  (#match? @fn "(^|\\.)dh\\.")) @pqc.dh.keygen

(call
  function: (attribute) @fn
  arguments: (argument_list
    (keyword_argument
      name: (identifier) @k
      value: (integer) @pqc_bits))
  (#match? @fn "\\.generate_(private_key|parameters)$")
  (#match? @fn "(^|\\.)dh\\.")
  (#eq? @k "key_size")) @pqc.dh.keygen

; TLS contexts that default to classical groups
(call
  function: (attribute) @fn
  (#match? @fn "(^|\\.)ssl\\.(SSLContext|create_default_context|wrap_socket)$")) @pqc.tls.classical

; EdDSA key generation
(call
  function: (attribute) @fn
  (#match? @fn "\\.generate$")
  (#match? @fn "(^|\\.)ed25519\\.")) @pqc.eddsa.keygen

; ECDH / X25519 key generation
(call
  function: (attribute) @fn
  (#match? @fn "\\.generate$")
  (#match? @fn "(^|\\.)x25519\\.")) @pqc.ecdh.keygen

; ECDH / X25519 key exchange
(call
  function: (attribute) @fn
  arguments: (argument_list
    (call
      function: (attribute) @_algo))
  (#match? @fn "\\.exchange$")
  (#match? @_algo "(^|\\.)ECDH$")) @pqc.ecdh.exchange

(call
  function: (attribute) @fn
  arguments: (argument_list
    (call
      function: (attribute) @_algo))
  (#match? @fn "\\.exchange$")
  (#match? @_algo "(^|\\.)X25519$")) @pqc.ecdh.exchange

; SHA-1
(call
  function: (attribute) @fn
  (#match? @fn "(^|\\.)hashlib\\.sha1$")) @pqc.sha1
