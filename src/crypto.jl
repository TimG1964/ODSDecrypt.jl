# ─── Ciphers, key derivation and padding used by ODF encryption ─────────────
#
# Algorithm identifiers as they appear in META-INF/manifest.xml.

const ALG_AES256_CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
const ALG_AES256_GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
const ALG_BLOWFISH   = "Blowfish CFB"

const START_SHA256_DSIG = "http://www.w3.org/2000/09/xmldsig#sha256"   # written for ODF 1.2 entries
const START_SHA256_ENC  = "http://www.w3.org/2001/04/xmlenc#sha256"    # written for wholesome
const START_SHA1        = "SHA1"

const KDF_PBKDF2   = "PBKDF2"
const KDF_ARGON2ID = "urn:org:documentfoundation:names:experimental:office:manifest:argon2id"

const CHECKSUM_SHA256_1K = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0#sha256-1k"
const CHECKSUM_LENGTH    = 1024

const GCM_IV_SIZE  = 12
const GCM_TAG_SIZE = 16
const CBC_IV_SIZE  = 16

# Limits LibreOffice itself enforces when reading (ZipFile.cxx)
const MAX_ARGON2_PASSES = 32
const MAX_ARGON2_MEMORY = 512 * 1024   # KiB
const MAX_ARGON2_LANES  = 32

legacy_error() = error("This file uses the legacy OpenOffice.org / ODF 1.1 encryption " *
                       "(Blowfish-CFB, SHA-1), which ODSDecrypt does not support. " *
                       "Re-save it in LibreOffice to upgrade its encryption.")

# Raw AES-CBC (no padding added or removed)
aes_cbc_decrypt(key, iv, ct) = decrypt(Decryptor("AES$(8 * length(key))", key), :CBC, iv, ct)
aes_cbc_encrypt(key, iv, pt) = encrypt(Encryptor("AES$(8 * length(key))", key), :CBC, iv, pt)

# W3C XML Encryption padding: 1–16 bytes, the last giving the count; the rest random
function w3c_pad(data::AbstractVector{UInt8}, rng::AbstractRNG)
    n = 16 - length(data) % 16
    return [data; rand(rng, UInt8, n - 1); UInt8(n)]
end

function w3c_unpad(data::AbstractVector{UInt8})
    (isempty(data) || length(data) % 16 != 0) && return nothing
    n = Int(data[end])
    1 <= n <= 16 || return nothing
    return data[1:end-n]
end

# The "start key": a hash of the UTF-8 password, which the KDF then stretches
function start_key(alg::AbstractString, password::String)
    alg in (START_SHA256_DSIG, START_SHA256_ENC) && return sha256(password)
    alg == START_SHA1 && legacy_error()
    error("Unsupported start-key algorithm: $alg")
end

function derive_key(ed, skey::Vector{UInt8})
    if ed.kdf == KDF_PBKDF2
        return pbkdf2("SHA1", skey, ed.salt, ed.iterations, ed.key_size)
    elseif ed.kdf == KDF_ARGON2ID
        t, m, p = ed.argon2
        (1 <= t <= MAX_ARGON2_PASSES && 1 <= p <= MAX_ARGON2_LANES && 8p <= m <= MAX_ARGON2_MEMORY) ||
            error("Argon2 parameters out of range: iterations=$t, memory=$m KiB, lanes=$p")
        return argon2id(skey, ed.salt; t, m, p, taglen = ed.key_size)
    end
    error("Unsupported key-derivation algorithm: $(ed.kdf)")
end

# Decrypt one entry's stored bytes. Returns the deflated plaintext, or nothing
# if the key is wrong (bad padding, checksum or GCM tag).
function decrypt_entry(ed, key::Vector{UInt8}, data::Vector{UInt8})
    if ed.algorithm == ALG_AES256_CBC
        (length(data) >= 16 && length(data) % 16 == 0) || return nothing
        padded = aes_cbc_decrypt(key, ed.iv, data)
        plain  = w3c_unpad(padded)
        plain === nothing && return nothing
        if ed.checksum !== nothing
            # LibreOffice digests the unpadded data; accept the padded reading
            # too, which only differs for entries shorter than 1 KiB.
            ok = any(sha256(@view(d[1:min(CHECKSUM_LENGTH, end)])) == ed.checksum for d in (plain, padded))
            ok || return nothing
        end
        return plain
    elseif ed.algorithm == ALG_AES256_GCM
        # XML Encryption 1.1: IV ‖ ciphertext ‖ tag
        length(data) >= GCM_IV_SIZE + GCM_TAG_SIZE || return nothing
        iv = data[1:GCM_IV_SIZE]
        return aes_gcm_decrypt(key, iv, data[GCM_IV_SIZE+1:end-GCM_TAG_SIZE], data[end-GCM_TAG_SIZE+1:end])
    end
    error("Unreachable: algorithm checked by parse_manifest")
end
