from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, dh, ed25519, x25519

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
dsa_key = dsa.generate_private_key(key_size=2048)
dh_params = dh.generate_parameters(generator=2, key_size=2048)
ed_key = ed25519.Ed25519PrivateKey.generate()
x25519_key = x25519.X25519PrivateKey.generate()
shared_p256 = ec_key.exchange(ec.ECDH(), peer_public_key)
shared_x = x25519_key.exchange(x25519.X25519(), peer_public_key)
