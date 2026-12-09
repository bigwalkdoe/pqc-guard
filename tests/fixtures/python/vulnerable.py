from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, dh, ed25519

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
dsa_key = dsa.generate_private_key(key_size=2048)
dh_params = dh.generate_parameters(generator=2, key_size=2048)
ed_key = ed25519.Ed25519PrivateKey.generate()
