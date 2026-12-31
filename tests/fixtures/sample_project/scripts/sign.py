from cryptography.hazmat.primitives.asymmetric import ec, rsa

key = ec.generate_private_key(ec.SECP256K1())
