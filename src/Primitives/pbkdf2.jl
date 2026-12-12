# ─── PBKDF2 (RFC 8018 §5.2) over Nettle's HMAC ───────────────────────────────

"""
    pbkdf2(hash, password, salt, iterations, dklen) -> Vector{UInt8}

PBKDF2 with HMAC-`hash` as the PRF, where `hash` is a Nettle hash name such as
`"SHA1"` or `"SHA256"`.
"""
function pbkdf2(hash::AbstractString, password::AbstractVector{UInt8}, salt::AbstractVector{UInt8},
                iterations::Integer, dklen::Integer)
    iterations >= 1 || throw(ArgumentError("PBKDF2 iterations must be ≥ 1, got $iterations"))
    # Nettle's hmac_digest resets the context to the keyed state, so one keyed
    # HMACState serves every iteration.
    h = HMACState(String(hash), Vector{UInt8}(password))
    out = UInt8[]
    block = 1
    while length(out) < dklen
        Nettle.update!(h, [Vector{UInt8}(salt); reinterpret(UInt8, [hton(UInt32(block))])])
        u = Nettle.digest!(h)
        f = copy(u)
        for _ in 2:iterations
            Nettle.update!(h, u)
            u = Nettle.digest!(h)
            f .⊻= u
        end
        append!(out, f)
        block += 1
    end
    return out[1:dklen]
end
