# ─── Encrypt an ODF package ──────────────────────────────────────────────────

read_input(x::AbstractString)        = read(x)
read_input(x::AbstractVector{UInt8}) = Vector{UInt8}(x)
# Seekable IO is read from the start (so a buffer just written to needs no
# seekstart); non-seekable streams from where they are.
read_input(x::IO)                    = read(x)
read_input(x::IOStream)              = read(seekstart(x))
read_input(x::IOBuffer)              = x.seekable ? read(seekstart(x)) : read(x)

write_output(x::AbstractString, bytes) = (write(x, bytes); nothing)
write_output(x::IO, bytes)             = (write(x, bytes); nothing)

const SCHEMES = (:wholesome, :odf12)

# LibreOffice 24.2+ default: the whole package, deflated, as one AES-256-GCM entry
function encrypt_wholesome(r::ZipReader, plain::Vector{UInt8}, mimetype, password::String, rng::AbstractRNG)
    iv = rand(rng, UInt8, GCM_IV_SIZE)
    ed = EncryptionData(ALG_AES256_GCM, iv, START_SHA256_ENC, KDF_ARGON2ID, rand(rng, UInt8, 16),
                        0, ARGON2_PARAMS, 32, nothing)
    key = derive_key(ed, start_key(ed.start_key_alg, password))
    ct, tag = aes_gcm_encrypt(key, iv, deflate_raw(plain))
    return write_package([
        ("mimetype", zip_readentry(r, "mimetype"), :stored),
        (WHOLESOME_ENTRY, [iv; ct; tag], :stored),
        (MANIFEST_PATH, Vector{UInt8}(wholesome_manifest(mimetype, length(plain), ed)), :deflate),
    ])
end

# ODF 1.2: every entry except mimetype, META-INF/* and directories encrypted
# separately with AES-256-CBC, each with its own salt and IV
function encrypt_odf12(r::ZipReader, password::String, rng::AbstractRNG)
    zip_has(r, MANIFEST_PATH) || error("Input is not an ODF package (no $MANIFEST_PATH)")
    skey = start_key(START_SHA256_DSIG, password)
    entries = Tuple{String,Vector{UInt8},Symbol}[("mimetype", zip_readentry(r, "mimetype"), :stored)]
    encrypted = Dict{String,Tuple{EncryptionData,Int}}()
    manifest_at = 0
    for i in 1:zip_nentries(r)
        name = zip_name(r, i)
        if name == "mimetype"
            continue
        elseif endswith(name, "/")
            push!(entries, (name, UInt8[], :dir))
        elseif name == MANIFEST_PATH
            push!(entries, (name, UInt8[], :deflate))       # filled in below
            manifest_at = length(entries)
        elseif startswith(name, "META-INF/")
            push!(entries, (name, zip_readentry(r, i), :deflate))
        else
            data = zip_readentry(r, i)
            deflated = deflate_raw(data)
            ed = EncryptionData(ALG_AES256_CBC, rand(rng, UInt8, CBC_IV_SIZE), START_SHA256_DSIG, KDF_PBKDF2,
                                rand(rng, UInt8, 16), PBKDF2_ITERATIONS, (0, 0, 0), 32,
                                sha256(@view deflated[1:min(CHECKSUM_LENGTH, end)]))
            key = derive_key(ed, skey)
            push!(entries, (name, aes_cbc_encrypt(key, ed.iv, w3c_pad(deflated, rng)), :stored))
            encrypted[name] = (ed, length(data))
        end
    end
    xml = encrypted_manifest(zip_readentry(r, MANIFEST_PATH, String), encrypted)
    entries[manifest_at] = (MANIFEST_PATH, Vector{UInt8}(xml), :deflate)
    return write_package(entries)
end

function encrypt_package(plain::Vector{UInt8}, password::String, scheme::Symbol;
                         rng::AbstractRNG = RandomDevice())
    r = open_package(plain, "Input")
    mimetype = read_mimetype(r, "Input")
    already = zip_has(r, WHOLESOME_ENTRY) ||
              (zip_has(r, MANIFEST_PATH) && any(!isnothing ∘ last, parse_manifest(zip_readentry(r, MANIFEST_PATH, String))))
    already && error("Input is already encrypted; decrypt it first")
    return scheme === :wholesome ? encrypt_wholesome(r, plain, mimetype, password, rng) :
                                   encrypt_odf12(r, password, rng)
end

"""
    encrypt_ods(input, output, password::AbstractString; scheme = :wholesome) -> Nothing

Password-protects an `.ods` file (or any ODF package) the way LibreOffice does,
producing a file LibreOffice opens after prompting for the password.

- `input`: a file path, a byte vector, or an `IO`. A seekable `IO` (`IOBuffer`,
  open file) is read from the start, whatever its current position; a
  non-seekable stream (pipe, socket) is read from its current position.
- `output`: a file path or an `IO`. The input is read completely first, so
  `output` may be the same path as `input`.
- `scheme`:
  - `:wholesome` (default, as LibreOffice 24.2+ writes): the whole package is
    encrypted as one entry with AES-256-GCM, key derived with Argon2id. Hides
    everything, including file names and sizes. Needs LibreOffice 24.2 or later
    to open.
  - `:odf12`: ODF 1.2 encryption, each file encrypted separately with
    AES-256-CBC, key derived with PBKDF2 (100 000 iterations). Readable by older
    LibreOffice and OpenOffice versions and other ODF applications.

```julia
encrypt_ods("plain.ods", "protected.ods", "secret")

# round trip
buf = decrypt_ods("protected.ods", "secret")

# for older readers
encrypt_ods("plain.ods", "protected.ods", "secret"; scheme = :odf12)
```
"""
function encrypt_ods(input, output, password::AbstractString; scheme::Symbol = :wholesome)
    scheme in SCHEMES || error("scheme must be one of $(join(repr.(SCHEMES), ", ")), got $(repr(scheme))")
    plain = read_input(input)
    write_output(output, encrypt_package(plain, String(password), scheme))
end
