# ─── Decrypt an ODF package ──────────────────────────────────────────────────

wrong_password() = error("Incorrect password (or the file is corrupted)")

# Decrypt every encrypted entry. Keys are cached, since all entries usually share
# one password but each ODF 1.2 entry has its own salt.
function decrypt_entries(r::ZipReader, manifest, password::String)
    skeys = Dict{String,Vector{UInt8}}()
    dkeys = Dict{Any,Vector{UInt8}}()
    out = Dict{String,Vector{UInt8}}()
    for (path, ed) in manifest
        ed === nothing && continue
        zip_has(r, path) || error("The manifest lists encrypted entry \"$path\" but the package does not contain it")
        skey = get!(() -> start_key(ed.start_key_alg, password), skeys, ed.start_key_alg)
        dk = (ed.start_key_alg, ed.kdf, ed.salt, ed.iterations, ed.argon2, ed.key_size)
        key = get!(() -> derive_key(ed, skey), dkeys, dk)
        deflated = decrypt_entry(ed, key, zip_readentry(r, path))
        deflated === nothing && wrong_password()
        plain = inflate_raw(deflated)
        plain === nothing && wrong_password()
        out[path] = plain
    end
    return out
end

function decrypt_package(bytes::Vector{UInt8}, password::String)::Vector{UInt8}
    r = open_package(bytes, "File")
    zip_has(r, MANIFEST_PATH) || error("File is not an ODF package (no $MANIFEST_PATH)")
    manifest = parse_manifest(zip_readentry(r, MANIFEST_PATH, String))
    any(!isnothing ∘ last, manifest) || error("File is not password-protected (no encrypted entries in its manifest)")

    plain = decrypt_entries(r, manifest, password)

    # Wholesome encryption: the single encrypted entry is the whole plain package
    if haskey(plain, WHOLESOME_ENTRY)
        inner = plain[WHOLESOME_ENTRY]
        (length(inner) >= 4 && inner[1:4] == ZIP_MAGIC) ||
            error("Decrypted \"$WHOLESOME_ENTRY\" is not a ZIP package")
        return inner
    end

    # ODF 1.2: rebuild the package with decrypted entries and a plain manifest
    entries = Tuple{String,Vector{UInt8},Symbol}[]
    zip_has(r, "mimetype") && push!(entries, ("mimetype", zip_readentry(r, "mimetype"), :stored))
    for i in 1:zip_nentries(r)
        name = zip_name(r, i)
        name == "mimetype" && continue
        if endswith(name, "/")
            push!(entries, (name, UInt8[], :dir))
        elseif name == MANIFEST_PATH
            push!(entries, (name, Vector{UInt8}(plain_manifest(zip_readentry(r, i, String))), :deflate))
        else
            push!(entries, (name, get(() -> zip_readentry(r, i), plain, name), :deflate))
        end
    end
    return write_package(entries)
end
