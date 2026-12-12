# ─── AES-GCM (NIST SP 800-38D) ───────────────────────────────────────────────
#
# Counter mode uses Nettle's AES in ECB mode (Nettle.jl exposes no GCM); GHASH
# is a pure-Julia GF(2^128) multiply with a 4-bit table (Shoup's method).

const GCM_R = UInt128(0xE1) << 120

be128(b::AbstractVector{UInt8}, i::Int = 1) =
    foldl((acc, k) -> (acc << 8) | b[i+k], 0:15; init = UInt128(0))

function put_be128!(out::AbstractVector{UInt8}, i::Int, x::UInt128)
    @inbounds for k in 15:-1:0
        out[i+k] = x % UInt8
        x >>= 8
    end
    return out
end

# Multiply by x in GCM's reflected bit order
@inline gf_shift(v::UInt128) = (v & 1) == 1 ? (v >> 1) ⊻ GCM_R : v >> 1

# M[i+1] = i·H for 4-bit i (bit 3 of i is the highest-order coefficient)
function ghash_table(h::UInt128)
    M = zeros(UInt128, 16)
    M[0b1000 + 1] = h
    M[0b0100 + 1] = gf_shift(h)
    M[0b0010 + 1] = gf_shift(M[0b0100 + 1])
    M[0b0001 + 1] = gf_shift(M[0b0010 + 1])
    for i in 2:15
        ispow2(i) && continue
        hi = 1 << (8 * sizeof(Int) - 1 - leading_zeros(i))
        M[i+1] = M[hi+1] ⊻ M[(i ⊻ hi)+1]
    end
    return M
end

# Reduction constants for shifting a product right by 4 bits
const GCM_R4 = let
    t = zeros(UInt128, 16)
    for i in 0:15
        v = UInt128(i)           # the 4 bits that fall off the low end
        acc = UInt128(0)
        for b in 0:3             # bit b falls off after (b+1) single shifts… computed directly:
            if (v >> b) & 1 == 1
                acc ⊻= GCM_R >> (3 - b)
            end
        end
        t[i+1] = acc
    end
    t
end

# X·H using the 4-bit table, processing X from its lowest-order nibble
function gf_mul(x::UInt128, M::Vector{UInt128})
    z = UInt128(0)
    @inbounds for k in 0:31
        nib = (x >> (4k)) & 0xf
        if k > 0
            z = (z >> 4) ⊻ GCM_R4[(z & 0xf) + 1]
        end
        z ⊻= M[nib+1]
    end
    return z
end

function ghash(M::Vector{UInt128}, a::AbstractVector{UInt8}, c::AbstractVector{UInt8})
    y = UInt128(0)
    for data in (a, c)
        n = length(data)
        blk = zeros(UInt8, 16)
        for i in 1:16:n
            k = min(16, n - i + 1)
            if k == 16
                y = gf_mul(y ⊻ be128(data, i), M)
            else
                fill!(blk, 0x00); copyto!(blk, 1, data, i, k)
                y = gf_mul(y ⊻ be128(blk), M)
            end
        end
    end
    lens = (UInt128(length(a) * 8) << 64) | UInt128(length(c) * 8)
    return gf_mul(y ⊻ lens, M)
end

function gcm_j0(M, iv::AbstractVector{UInt8})
    length(iv) == 12 && return be128([iv; 0x00; 0x00; 0x00; 0x01])
    return ghash(M, UInt8[], iv)
end

# XOR data with the AES-CTR keystream starting at inc32(j0)
function gcm_ctr(enc, j0::UInt128, data::AbstractVector{UInt8})
    n = length(data)
    nblocks = cld(n, 16)
    ctrs = Vector{UInt8}(undef, 16 * nblocks)
    hi = j0 & ~UInt128(0xffffffff)
    lo = UInt32(j0 & 0xffffffff)
    for b in 1:nblocks
        put_be128!(ctrs, 16(b-1) + 1, hi | UInt128(lo + UInt32(b)))   # wraps mod 2^32
    end
    ks = nblocks == 0 ? UInt8[] : encrypt(enc, ctrs)
    out = Vector{UInt8}(undef, n)
    @inbounds for i in 1:n
        out[i] = data[i] ⊻ ks[i]
    end
    return out
end

function gcm_setup(key::AbstractVector{UInt8})
    length(key) in (16, 24, 32) || throw(ArgumentError("AES key must be 16, 24 or 32 bytes"))
    enc = Encryptor("AES$(8 * length(key))", Vector{UInt8}(key))
    h = be128(encrypt(enc, zeros(UInt8, 16)))
    return enc, ghash_table(h)
end

function gcm_tag(enc, M, j0, aad, ct)
    s = ghash(M, aad, ct)
    t = zeros(UInt8, 16)
    put_be128!(t, 1, s)
    return t .⊻ encrypt(enc, put_be128!(zeros(UInt8, 16), 1, j0))
end

"""
    aes_gcm_encrypt(key, iv, plaintext; aad = UInt8[]) -> (ciphertext, tag)

AES-GCM encryption with a 16-byte tag.
"""
function aes_gcm_encrypt(key::AbstractVector{UInt8}, iv::AbstractVector{UInt8},
                         plaintext::AbstractVector{UInt8}; aad::AbstractVector{UInt8} = UInt8[])
    enc, M = gcm_setup(key)
    j0 = gcm_j0(M, iv)
    ct = gcm_ctr(enc, j0, plaintext)
    return ct, gcm_tag(enc, M, j0, aad, ct)
end

"""
    aes_gcm_decrypt(key, iv, ciphertext, tag; aad = UInt8[]) -> Union{Vector{UInt8}, Nothing}

AES-GCM decryption. Returns `nothing` if the tag does not verify (wrong key or
tampered data); no plaintext is released in that case.
"""
function aes_gcm_decrypt(key::AbstractVector{UInt8}, iv::AbstractVector{UInt8},
                         ciphertext::AbstractVector{UInt8}, tag::AbstractVector{UInt8};
                         aad::AbstractVector{UInt8} = UInt8[])
    enc, M = gcm_setup(key)
    j0 = gcm_j0(M, iv)
    expected = gcm_tag(enc, M, j0, aad, ciphertext)
    (4 <= length(tag) <= 16 && consttime_equal(expected[1:length(tag)], tag)) || return nothing
    return gcm_ctr(enc, j0, ciphertext)
end

# Compare without an early exit, so timing does not reveal where a tag differs
function consttime_equal(a::AbstractVector{UInt8}, b::AbstractVector{UInt8})
    length(a) == length(b) || return false
    acc = 0x00
    @inbounds for i in eachindex(a, b)
        acc |= a[i] ⊻ b[i]
    end
    return acc == 0x00
end
