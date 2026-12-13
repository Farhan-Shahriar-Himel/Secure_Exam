from secureexam.crypto import (
    aes_decrypt, aes_encrypt, elgamal_sign, elgamal_verify,
    factor_by_trial_division, generate_elgamal_keypair, generate_rsa_keypair,
    is_probable_prime, recover_rsa_private, rsa_decrypt_bytes,
    rsa_encrypt_bytes, sha256_hex,
)


def test_miller_rabin():
    assert is_probable_prime(104729)
    assert not is_probable_prime(104728)
    assert not is_probable_prime(1)


def test_weak_rsa_attack_recovers_aes_key_and_paper():
    rsa = generate_rsa_keypair(48)
    original = b"SecureExam weak-key demonstration paper"
    encrypted = aes_encrypt(original)
    blocks = rsa_encrypt_bytes(bytes.fromhex(encrypted["key"]), rsa["n"], rsa["e"])
    assert len(blocks) == 4
    assert all(block["length"] == 4 for block in blocks)
    factor = factor_by_trial_division(rsa["n"], timeout_seconds=10)
    assert factor["factored"]
    private = recover_rsa_private(rsa["n"], rsa["e"], factor["p"], factor["q"])
    recovered_key = rsa_decrypt_bytes(blocks, private, use_crt=False)
    assert recovered_key.hex() == encrypted["key"]
    assert aes_decrypt(encrypted["ciphertext"], encrypted["nonce"], encrypted["tag"], recovered_key) == original


def test_rsa_crt_roundtrip():
    rsa = generate_rsa_keypair(48)
    message = b"1234567890abcdef"
    blocks = rsa_encrypt_bytes(message, rsa["n"], rsa["e"])
    assert rsa_decrypt_bytes(blocks, rsa, use_crt=True) == message


def test_elgamal_signature_detects_change():
    private = generate_elgamal_keypair(128)
    public = {key: private[key] for key in ("p", "g", "y")}
    digest = sha256_hex(b"original question paper")
    signature = elgamal_sign(digest, private)
    assert elgamal_verify(digest, signature, public)
    assert not elgamal_verify(sha256_hex(b"changed question paper"), signature, public)


def test_aes_gcm_detects_ciphertext_change():
    encrypted = aes_encrypt(b"authenticated confidential paper")
    altered = ("00" if encrypted["ciphertext"][:2] != "00" else "01") + encrypted["ciphertext"][2:]
    try:
        aes_decrypt(altered, encrypted["nonce"], encrypted["tag"], bytes.fromhex(encrypted["key"]))
    except Exception:
        pass
    else:
        raise AssertionError("AES-GCM accepted altered ciphertext")
