# rsa.generate_private_key(public_exponent=65537, key_size=2048)
# ec.generate_private_key(ec.SECP256R1())
# dsa.generate_private_key(key_size=2048)
# dh.generate_parameters(generator=2, key_size=2048)

raw = """
rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec.generate_private_key(ec.SECP256R1())
dsa.generate_private_key(key_size=2048)
dh.generate_parameters(generator=2, key_size=2048)
"""

other = '''
rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec.generate_private_key(ec.SECP256R1())
dsa.generate_private_key(key_size=2048)
dh.generate_parameters(generator=2, key_size=2048)
'''
