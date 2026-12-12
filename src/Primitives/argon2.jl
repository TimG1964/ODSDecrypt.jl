# ─── Argon2id (RFC 9106, version 0x13) ───────────────────────────────────────
#
# Memory is a 128 × m′ matrix of UInt64: column k is 1 KiB block k, and lane l
# holds columns l*q+1 … (l+1)*q. Lanes within a slice are independent and are
# filled in parallel tasks when Julia has more than one thread.

const ARGON2_VERSION   = 0x13
const ARGON2_TYPE_ID   = 2            # Argon2id
const ARGON2_SYNC      = 4            # slices per pass
const ARGON2_BLOCK_U64 = 128

le32(x::Integer) = reinterpret(UInt8, [htol(UInt32(x))])

# Variable-length hash H′ (RFC 9106 §3.3)
function blake2b_long(T::Integer, x::AbstractVector{UInt8})
    T <= 64 && return blake2b((le32(T), x), T)
    r = cld(T, 32) - 2
    out = Vector{UInt8}(undef, T)
    v = blake2b((le32(T), x), 64)
    out[1:32] = @view v[1:32]
    for i in 2:r
        v = blake2b(v, 64)
        out[32(i-1)+1:32i] = @view v[1:32]
    end
    out[32r+1:T] = blake2b(v, T - 32r)
    return out
end

@inline function argon2_gb!(v::AbstractVector{UInt64}, a, b, c, d)
    @inbounds begin
        va, vb, vc, vd = v[a], v[b], v[c], v[d]
        va = va + vb + 2 * (va % UInt32) * (vb % UInt32); vd = bitrotate(vd ⊻ va, -32)
        vc = vc + vd + 2 * (vc % UInt32) * (vd % UInt32); vb = bitrotate(vb ⊻ vc, -24)
        va = va + vb + 2 * (va % UInt32) * (vb % UInt32); vd = bitrotate(vd ⊻ va, -16)
        vc = vc + vd + 2 * (vc % UInt32) * (vd % UInt32); vb = bitrotate(vb ⊻ vc, -63)
        v[a], v[b], v[c], v[d] = va, vb, vc, vd
    end
    return nothing
end

# Permutation P on 16 words v[i[1]] … v[i[16]] (RFC 9106 §3.6)
@inline function argon2_p!(v, i::NTuple{16,Int})
    argon2_gb!(v, i[1], i[5], i[9],  i[13])
    argon2_gb!(v, i[2], i[6], i[10], i[14])
    argon2_gb!(v, i[3], i[7], i[11], i[15])
    argon2_gb!(v, i[4], i[8], i[12], i[16])
    argon2_gb!(v, i[1], i[6], i[11], i[16])
    argon2_gb!(v, i[2], i[7], i[12], i[13])
    argon2_gb!(v, i[3], i[8], i[9],  i[14])
    argon2_gb!(v, i[4], i[5], i[10], i[15])
end

# Word indices P acts on: rows are 16 consecutive words; columns are the word
# pairs 2i, 2i+1 of each of the 8 rows.
const ARGON2_ROWS = ntuple(i -> ntuple(j -> 16(i-1) + j, 16), 8)
const ARGON2_COLS = ntuple(i -> ntuple(j -> 2(i-1) + 16((j-1) >> 1) + ((j-1) & 1) + 1, 16), 8)

# Compression G on 1 KiB blocks stored in arrays at word offsets (0-based):
# out = P(X ⊻ Y) ⊻ (X ⊻ Y), ⊻= out's old value if `xor_into`.
# r and q are 128-word scratch buffers.
function argon2_g!(out::Array{UInt64}, oo::Int, x::Array{UInt64}, xo::Int, y::Array{UInt64}, yo::Int,
                   r::Vector{UInt64}, q::Vector{UInt64}, xor_into::Bool)
    @inbounds for k in 1:ARGON2_BLOCK_U64
        r[k] = x[xo+k] ⊻ y[yo+k]
        q[k] = r[k]
    end
    for idx in ARGON2_ROWS
        argon2_p!(q, idx)
    end
    for idx in ARGON2_COLS
        argon2_p!(q, idx)
    end
    if xor_into
        @inbounds for k in 1:ARGON2_BLOCK_U64
            out[oo+k] ⊻= q[k] ⊻ r[k]
        end
    else
        @inbounds for k in 1:ARGON2_BLOCK_U64
            out[oo+k] = q[k] ⊻ r[k]
        end
    end
    return out
end

function bytes_to_block!(blk::AbstractVector{UInt64}, b::AbstractVector{UInt8})
    @inbounds for k in 1:ARGON2_BLOCK_U64
        w = UInt64(0)
        for j in 7:-1:0
            w = (w << 8) | b[8(k-1)+j+1]
        end
        blk[k] = w
    end
    return blk
end

function block_to_bytes(blk::AbstractVector{UInt64})
    out = Vector{UInt8}(undef, 1024)
    @inbounds for k in 1:ARGON2_BLOCK_U64, j in 0:7
        out[8(k-1)+j+1] = (blk[k] >> (8j)) % UInt8
    end
    return out
end

# Fill one segment (lane `lane`, slice `slice`, pass `pass`); all indices 0-based
# as in the RFC, converted to 1-based columns on access.
function argon2_fill_segment!(B::Matrix{UInt64}, pass::Int, lane::Int, slice::Int, p::Int, q::Int, mprime::Int, t::Int)
    seglen = q ÷ ARGON2_SYNC
    r  = Vector{UInt64}(undef, ARGON2_BLOCK_U64)
    sq = Vector{UInt64}(undef, ARGON2_BLOCK_U64)
    data_independent = pass == 0 && slice < 2
    addr  = zeros(UInt64, ARGON2_BLOCK_U64)
    input = zeros(UInt64, ARGON2_BLOCK_U64)
    zero  = zeros(UInt64, ARGON2_BLOCK_U64)
    tmp   = zeros(UInt64, ARGON2_BLOCK_U64)
    if data_independent
        input[1:6] = UInt64[pass, lane, slice, mprime, t, ARGON2_TYPE_ID]
    end
    col(j) = lane * q + j + 1          # 0-based column within lane → matrix column
    start = (pass == 0 && slice == 0) ? 2 : 0
    for idx in start:seglen-1
        j = slice * seglen + idx       # position within lane
        prev = j == 0 ? q - 1 : j - 1
        if data_independent
            # address block k (counter k+1) covers segment indices 128k … 128k+127
            if idx % 128 == 0 || idx == start
                input[7] = UInt64(idx ÷ 128 + 1)
                argon2_g!(tmp, 0, zero, 0, input, 0, r, sq, false)
                argon2_g!(addr, 0, zero, 0, tmp, 0, r, sq, false)
            end
            pseudo = addr[idx % 128 + 1]
        else
            pseudo = B[1, col(prev)]
        end
        j1 = pseudo % UInt32
        j2 = (pseudo >> 32) % UInt32
        ref_lane = (pass == 0 && slice == 0) ? lane : Int(j2 % UInt32(p))
        same = ref_lane == lane
        W = if pass == 0
            same ? slice * seglen + idx - 1 : slice * seglen - (idx == 0 ? 1 : 0)
        else
            same ? q - seglen + idx - 1 : q - seglen - (idx == 0 ? 1 : 0)
        end
        x = (UInt64(j1) * UInt64(j1)) >> 32
        y = (UInt64(W) * x) >> 32
        z = W - 1 - Int(y)
        startpos = (pass != 0 && slice != ARGON2_SYNC - 1) ? (slice + 1) * seglen : 0
        ref = (startpos + z) % q
        off(c) = ARGON2_BLOCK_U64 * (c - 1)      # word offset of matrix column c
        argon2_g!(B, off(col(j)), B, off(col(prev)), B, off(ref_lane * q + ref + 1), r, sq, pass != 0)
    end
end

"""
    argon2id(password, salt; t, m, p, taglen = 32, secret = UInt8[], ad = UInt8[]) -> Vector{UInt8}

Argon2id (RFC 9106, version 0x13): `t` passes over `m` KiB of memory with `p` lanes.
"""
function argon2id(password::AbstractVector{UInt8}, salt::AbstractVector{UInt8};
                  t::Integer, m::Integer, p::Integer, taglen::Integer = 32,
                  secret::AbstractVector{UInt8} = UInt8[], ad::AbstractVector{UInt8} = UInt8[])
    1 <= p <= 0xFFFFFF || throw(ArgumentError("Argon2 lanes must be 1–2^24-1, got $p"))
    t >= 1 || throw(ArgumentError("Argon2 iterations must be ≥ 1, got $t"))
    m >= 8p || throw(ArgumentError("Argon2 memory must be ≥ 8·lanes KiB, got $m"))
    taglen >= 4 || throw(ArgumentError("Argon2 tag must be ≥ 4 bytes"))
    length(salt) >= 8 || throw(ArgumentError("Argon2 salt must be ≥ 8 bytes"))

    h0 = blake2b((le32(p), le32(taglen), le32(m), le32(t), le32(ARGON2_VERSION), le32(ARGON2_TYPE_ID),
                  le32(length(password)), password, le32(length(salt)), salt,
                  le32(length(secret)), secret, le32(length(ad)), ad), 64)
    mprime = 4p * (m ÷ (4p))
    q = mprime ÷ p
    B = Matrix{UInt64}(undef, ARGON2_BLOCK_U64, mprime)
    for lane in 0:p-1, j in 0:1
        bytes_to_block!(view(B, :, lane * q + j + 1), blake2b_long(1024, [h0; le32(j); le32(lane)]))
    end
    for pass in 0:t-1, slice in 0:ARGON2_SYNC-1
        if p > 1 && Threads.nthreads() > 1
            @sync for lane in 0:p-1
                Threads.@spawn argon2_fill_segment!(B, pass, lane, slice, Int(p), q, mprime, Int(t))
            end
        else
            for lane in 0:p-1
                argon2_fill_segment!(B, pass, lane, slice, Int(p), q, mprime, Int(t))
            end
        end
    end
    c = B[:, q]                         # last block of lane 0
    for lane in 1:p-1
        c .⊻= @view B[:, lane * q + q]
    end
    return blake2b_long(taglen, block_to_bytes(c))
end
