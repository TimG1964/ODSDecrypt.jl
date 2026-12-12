# ─── BLAKE2b (RFC 7693) ──────────────────────────────────────────────────────
#
# Unkeyed or keyed BLAKE2b with 1–64 byte output. Needed by Argon2 (RFC 9106),
# which uses it both directly and through the variable-length hash H′.

const BLAKE2B_IV = (
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
)

const BLAKE2B_SIGMA = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
)

@inline function blake2b_g!(v::Vector{UInt64}, a, b, c, d, x::UInt64, y::UInt64)
    @inbounds begin
        v[a] = v[a] + v[b] + x; v[d] = bitrotate(v[d] ⊻ v[a], -32)
        v[c] = v[c] + v[d];     v[b] = bitrotate(v[b] ⊻ v[c], -24)
        v[a] = v[a] + v[b] + y; v[d] = bitrotate(v[d] ⊻ v[a], -16)
        v[c] = v[c] + v[d];     v[b] = bitrotate(v[b] ⊻ v[c], -63)
    end
    return nothing
end

# Compress one 128-byte block (as 16 little-endian words) into state h
function blake2b_compress!(h::Vector{UInt64}, v::Vector{UInt64}, m::Vector{UInt64},
                           t::UInt128, last::Bool)
    @inbounds begin
        for i in 1:8
            v[i] = h[i]
            v[i+8] = BLAKE2B_IV[i]
        end
        v[13] ⊻= t % UInt64
        v[14] ⊻= (t >> 64) % UInt64
        last && (v[15] = ~v[15])
        for r in 0:11
            s = BLAKE2B_SIGMA[r % 10 + 1]
            blake2b_g!(v, 1, 5,  9, 13, m[s[1]+1],  m[s[2]+1])
            blake2b_g!(v, 2, 6, 10, 14, m[s[3]+1],  m[s[4]+1])
            blake2b_g!(v, 3, 7, 11, 15, m[s[5]+1],  m[s[6]+1])
            blake2b_g!(v, 4, 8, 12, 16, m[s[7]+1],  m[s[8]+1])
            blake2b_g!(v, 1, 6, 11, 16, m[s[9]+1],  m[s[10]+1])
            blake2b_g!(v, 2, 7, 12, 13, m[s[11]+1], m[s[12]+1])
            blake2b_g!(v, 3, 8,  9, 14, m[s[13]+1], m[s[14]+1])
            blake2b_g!(v, 4, 5, 10, 15, m[s[15]+1], m[s[16]+1])
        end
        for i in 1:8
            h[i] ⊻= v[i] ⊻ v[i+8]
        end
    end
    return h
end

"""
    blake2b(data, outlen = 64; key = UInt8[]) -> Vector{UInt8}

BLAKE2b hash (RFC 7693) of `data` with an `outlen`-byte digest (1–64), optionally
keyed with a key of up to 64 bytes. `data` may be a byte vector or a tuple/vector of
byte vectors, which are hashed as if concatenated.
"""
blake2b(data::AbstractVector{UInt8}, outlen::Integer = 64; key::AbstractVector{UInt8} = UInt8[]) =
    blake2b((data,), outlen; key)

function blake2b(parts::Union{Tuple,AbstractVector{<:AbstractVector{UInt8}}}, outlen::Integer = 64;
                 key::AbstractVector{UInt8} = UInt8[])
    1 <= outlen <= 64 || throw(ArgumentError("BLAKE2b output length must be 1–64 bytes, got $outlen"))
    length(key) <= 64 || throw(ArgumentError("BLAKE2b key must be at most 64 bytes"))
    h = collect(BLAKE2B_IV)
    h[1] ⊻= 0x01010000 ⊻ (UInt64(length(key)) << 8) ⊻ UInt64(outlen)
    v = zeros(UInt64, 16)
    m = zeros(UInt64, 16)
    buf = zeros(UInt8, 128)
    fill = 0                       # bytes waiting in buf
    t = UInt128(0)                 # bytes compressed so far (incl. buf when flushed)

    function absorb(x)
        for byte in x
            if fill == 128         # only compress a full buffer once more data arrives
                t += 128
                load_words!(m, buf)
                blake2b_compress!(h, v, m, t, false)
                fill = 0
            end
            fill += 1
            @inbounds buf[fill] = byte
        end
    end

    if !isempty(key)
        absorb(key)
        absorb(zeros(UInt8, 128 - length(key)))
    end
    for p in parts
        absorb(p)
    end
    t += fill
    buf[fill+1:end] .= 0x00
    load_words!(m, buf)
    blake2b_compress!(h, v, m, t, true)
    out = Vector{UInt8}(undef, 64)
    for i in 1:8, j in 0:7
        out[8(i-1)+j+1] = (h[i] >> (8j)) % UInt8
    end
    return out[1:outlen]
end

@inline function load_words!(m::Vector{UInt64}, buf::Vector{UInt8})
    @inbounds for i in 1:16
        w = UInt64(0)
        for j in 7:-1:0
            w = (w << 8) | buf[8(i-1)+j+1]
        end
        m[i] = w
    end
    return m
end
