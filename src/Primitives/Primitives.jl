"""
    ODSDecrypt.Primitives

Cryptographic building blocks that no maintained Julia package provided when
ODSDecrypt was written: BLAKE2b, Argon2id, AES-GCM and PBKDF2. Self-contained
(depends only on Nettle for AES and HMAC) so it can be lifted into another
package later. Each is checked against its RFC/NIST test
vectors in the test suite.
"""
module Primitives

using Nettle: Nettle, Encryptor, encrypt, HMACState

export blake2b, argon2id, aes_gcm_encrypt, aes_gcm_decrypt, pbkdf2, consttime_equal

include("blake2b.jl")
include("argon2.jl")
include("gcm.jl")
include("pbkdf2.jl")

end # module
