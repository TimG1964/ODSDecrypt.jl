module ODSDecrypt

using Nettle: Decryptor, Encryptor, decrypt, encrypt   # AES-CBC (see crypto.jl)
using SHA                                              # start keys and checksums
using XML                                              # META-INF/manifest.xml
using Base64
using ZipArchives
using CodecZlib                                        # raw deflate/inflate
using Random: AbstractRNG, RandomDevice                # OS CSPRNG for salts and IVs

export decrypt_ods, encrypt_ods

include("Primitives/Primitives.jl")
using .Primitives: argon2id, aes_gcm_encrypt, aes_gcm_decrypt, pbkdf2

include("package.jl")
include("crypto.jl")
include("manifest.jl")
include("decrypt.jl")
include("encrypt.jl")

# ─── Main public function ─────────────────────────────────────────────────────

"""
    decrypt_ods(path::AbstractString, password::AbstractString) -> IOBuffer

Decrypts a password-protected `.ods` file (or any ODF package, such as `.odt`)
and returns an `IOBuffer`, positioned at the start, containing the plain
package, which can be written to disk or handed to an ODS reader.

```julia
buf = decrypt_ods("protected.ods", "secret")
write("plain.ods", buf)
```

Both encryption schemes LibreOffice writes are supported: AES-256-GCM with
Argon2id (LibreOffice 24.2+), and ODF 1.2's AES-256-CBC with PBKDF2. The legacy
Blowfish encryption of OpenOffice.org and ODF 1.0/1.1 is not.
"""
function decrypt_ods(path::AbstractString, password::AbstractString)::IOBuffer
    return IOBuffer(decrypt_package(read(path), String(password)))
end

end # module
