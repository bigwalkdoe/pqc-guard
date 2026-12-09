; RSA key generation
(call_expression
  function: (scoped_identifier) @fn
  arguments: (arguments
    (integer_literal) @pqc_bits)
  (#match? @fn "(^|::)RsaPrivateKey::new$")) @pqc.rsa.keygen

; RSA encryption
(call_expression
  function: (scoped_identifier) @fn
  (#match? @fn "(^|::)RsaPublicKey::encrypt$")) @pqc.rsa.encrypt

; RSA signing
(call_expression
  function: (scoped_identifier) @fn
  (#match? @fn "(^|::)RsaKeyPair::from_pkcs8$")) @pqc.rsa.sign

; ECDH key exchange, with curve
(call_expression
  function: (scoped_identifier) @fn
  arguments: (arguments
    (reference_expression
      value: (scoped_identifier
        name: (identifier) @pqc_curve)))
  (#match? @fn "(^|::)EphemeralPrivateKey::generate$")
  (#match? @pqc_curve "^(ECDH_P(256|384|521)|X25519)$")) @pqc.ecdh.exchange

; ECDSA key generation, with p256/p384/p521 curve from the path
(call_expression
  function: (scoped_identifier
    path: (scoped_identifier
      path: (identifier) @pqc_curve
      name: (identifier) @_type)
    name: (identifier) @method)
  (#match? @pqc_curve "^p(256|384|521)$")
  (#eq? @_type "SecretKey")
  (#eq? @method "random")) @pqc.ecdsa.keygen

; EdDSA key generation
(call_expression
  function: (scoped_identifier) @fn
  (#match? @fn "ed25519_dalek::SigningKey::generate$")) @pqc.eddsa.keygen

; RSA key generation (openssl crate)
(call_expression
  function: (scoped_identifier) @fn
  arguments: (arguments
    (integer_literal) @pqc_bits)
  (#match? @fn "(^|::)Rsa::generate$")) @pqc.rsa.keygen

; ECDSA key generation (openssl crate)
(call_expression
  function: (scoped_identifier) @fn
  (#match? @fn "(^|::)EcKey::generate$")) @pqc.ecdsa.keygen

; ECDSA key generation (ring)
(call_expression
  function: (scoped_identifier) @fn
  (#match? @fn "(^|::)EcdsaKeyPair::generate_pkcs8$")) @pqc.ecdsa.keygen

; TLS config builder (rustls)
(call_expression
  function: (scoped_identifier
    path: (identifier) @type
    name: (identifier) @method)
  (#any-of? @type "ClientConfig" "ServerConfig")
  (#eq? @method "builder")) @pqc.tls.classical

(call_expression
  function: (scoped_identifier
    path: (scoped_identifier
      name: (identifier) @type)
    name: (identifier) @method)
  (#any-of? @type "ClientConfig" "ServerConfig")
  (#eq? @method "builder")) @pqc.tls.classical

; SHA-1
(call_expression
  function: (scoped_identifier) @fn
  (#match? @fn "(^|::)Sha1::(new|digest)$")) @pqc.sha1
