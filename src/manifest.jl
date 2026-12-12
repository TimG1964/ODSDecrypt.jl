# ─── META-INF/manifest.xml ───────────────────────────────────────────────────
#
# Encryption as written by LibreOffice 26.8 (checked against its output; see
# test/fixtures). Both schemes hash the UTF-8 password with SHA-256 (the "start
# key") and stretch it with a KDF; every encrypted entry is raw-deflated first
# and stored (method 0) in the zip, with manifest:size = uncompressed size.
#
# • ODF 1.2 (ODF version ≤ 1.4, or 1.2/1.3 Extended): each entry except mimetype
#   and META-INF/* is encrypted separately, with its own 16-byte salt and IV.
#     start key  xmldsig#sha256
#     KDF        PBKDF2-HMAC-SHA1, 100 000 iterations, 32-byte key
#     cipher     AES-256-CBC, W3C padding (random bytes, last = count)
#     checksum   sha256-1k: SHA-256 of the first 1024 bytes of deflated data
#
# • "Wholesome" (LibreOffice 24.2+, default "1.4 Extended"): the complete plain
#   package is deflated and encrypted as one entry, `encrypted-package`, next to
#   `mimetype` and a manifest with only that entry; no checksum (GCM's tag).
#     start key  xmlenc#sha256
#     KDF        Argon2id, t = 3, m = 65 536 KiB, p = 4, 16-byte salt, 32-byte key
#     cipher     AES-256-GCM, 12-byte IV; stored as IV ‖ ciphertext ‖ 16-byte tag

const NS_MANIFEST = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"
const NS_LOEXT    = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"

const PBKDF2_ITERATIONS = 100_000
const ARGON2_PARAMS     = (3, 65536, 4)     # iterations, memory (KiB), lanes

local_name(s::AbstractString) = (i = findlast(':', s); i === nothing ? String(s) : String(s[i+1:end]))

function local_attrs(node)
    a = XML.attributes(node)
    a === nothing && return Dict{String,String}()
    return Dict{String,String}(local_name(k) => String(v) for (k, v) in a)
end

elements(node) = [c for c in XML.children(node) if XML.nodetype(c) == XML.Element]

function root_element(xml::AbstractString)
    doc = XML.parse(XML.Node, String(xml))
    XML.nodetype(doc) == XML.Element && return doc
    return first(c for c in XML.children(doc) if XML.nodetype(c) == XML.Element)
end

# One file-entry's encryption parameters
struct EncryptionData
    algorithm::String
    iv::Vector{UInt8}
    start_key_alg::String
    kdf::String
    salt::Vector{UInt8}
    iterations::Int
    argon2::NTuple{3,Int}
    key_size::Int
    checksum::Union{Nothing,Vector{UInt8}}
end

function parse_encryption_data(node)
    a = local_attrs(node)
    alg = kd = sk = nothing
    for c in elements(node)
        t = local_name(XML.tag(c))
        t == "algorithm"            && (alg = local_attrs(c))
        t == "key-derivation"       && (kd = local_attrs(c))
        t == "start-key-generation" && (sk = local_attrs(c))
    end
    (alg === nothing || kd === nothing) && error("Malformed manifest: encryption-data lacks algorithm or key-derivation")
    algorithm = alg["algorithm-name"]
    algorithm == ALG_BLOWFISH && legacy_error()
    algorithm in (ALG_AES256_CBC, ALG_AES256_GCM) || error("Unsupported encryption algorithm: $algorithm")
    # ODF 1.2 says start-key-generation defaults to SHA1 (which implies the legacy scheme)
    start_alg = sk === nothing ? START_SHA1 : sk["start-key-generation-name"]

    checksum = nothing
    if haskey(a, "checksum")
        ctype = get(a, "checksum-type", "SHA1/1K")
        ctype == CHECKSUM_SHA256_1K || (ctype == "SHA1/1K" ? legacy_error() : error("Unsupported checksum type: $ctype"))
        checksum = base64decode(a["checksum"])
    end
    num(d, k, default) = haskey(d, k) ? parse(Int, d[k]) : default
    return EncryptionData(algorithm, base64decode(get(alg, "initialisation-vector", "")), start_alg,
                          kd["key-derivation-name"], base64decode(get(kd, "salt", "")),
                          num(kd, "iteration-count", 0),
                          (num(kd, "argon2-iterations", 0), num(kd, "argon2-memory", 0), num(kd, "argon2-lanes", 0)),
                          num(kd, "key-size", 16), checksum)
end

# full-path => (EncryptionData or nothing) for every file-entry, in order
function parse_manifest(xml::AbstractString)
    root = try
        root_element(xml)
    catch e
        error("Could not parse $MANIFEST_PATH: $(sprint(showerror, e))")
    end
    entries = Pair{String,Union{Nothing,EncryptionData}}[]
    for fe in elements(root)
        local_name(XML.tag(fe)) == "file-entry" || continue
        path = local_attrs(fe)["full-path"]
        ed = nothing
        for c in elements(fe)
            local_name(XML.tag(c)) == "encryption-data" && (ed = parse_encryption_data(c))
        end
        push!(entries, path => ed)
    end
    return entries
end

# Remove encryption-data elements and manifest:size attributes, keeping the
# rest of LibreOffice's formatting byte-for-byte.
function plain_manifest(xml::AbstractString)
    s = replace(String(xml), r"\s*<((?:\w+:)?)encryption-data\b(?s:.*?)</\1encryption-data>" => "")
    s = replace(s, r"\s(\w+:)?size=\"\d*\"" => "")
    # entries left with no children become self-closing again, as LibreOffice writes them
    s = replace(s, r"(<((?:\w+:)?)file-entry\b[^>]*?)>\s*</\2file-entry>" => s"\1/>")
    return s
end

# ─── Building encrypted manifests ─────────────────────────────────────────────

xml_escape(s::AbstractString) =
    replace(String(s), "&" => "&amp;", "<" => "&lt;", ">" => "&gt;", "\"" => "&quot;")

function encryption_data_xml(ed::EncryptionData, indent)
    b64 = base64encode
    io = IOBuffer()
    if ed.checksum === nothing
        print(io, indent, "<manifest:encryption-data>\n")
    else
        print(io, indent, "<manifest:encryption-data manifest:checksum-type=\"", CHECKSUM_SHA256_1K,
              "\" manifest:checksum=\"", b64(ed.checksum), "\">\n")
    end
    print(io, indent, " <manifest:algorithm manifest:algorithm-name=\"", ed.algorithm,
          "\" manifest:initialisation-vector=\"", b64(ed.iv), "\"/>\n")
    print(io, indent, " <manifest:start-key-generation manifest:start-key-generation-name=\"",
          ed.start_key_alg, "\" manifest:key-size=\"32\"/>\n")
    if ed.kdf == KDF_PBKDF2
        print(io, indent, " <manifest:key-derivation manifest:key-derivation-name=\"PBKDF2\" manifest:iteration-count=\"",
              ed.iterations, "\" manifest:salt=\"", b64(ed.salt), "\" manifest:key-size=\"", ed.key_size, "\"/>\n")
    else
        t, m, p = ed.argon2
        print(io, indent, " <manifest:key-derivation manifest:key-derivation-name=\"", ed.kdf,
              "\" loext:argon2-iterations=\"", t, "\" loext:argon2-memory=\"", m, "\" loext:argon2-lanes=\"", p,
              "\" manifest:salt=\"", b64(ed.salt), "\" manifest:key-size=\"", ed.key_size, "\"/>\n")
    end
    print(io, indent, "</manifest:encryption-data>\n")
    return String(take!(io))
end

const MANIFEST_HEAD = """<?xml version="1.0" encoding="UTF-8"?>\n"""

# The outer manifest of a wholesome package: just the encrypted-package entry
function wholesome_manifest(mimetype::AbstractString, size::Integer, ed::EncryptionData)
    return string(MANIFEST_HEAD,
        """<manifest:manifest xmlns:manifest="$NS_MANIFEST" manifest:version="1.4" xmlns:loext="$NS_LOEXT">\n""",
        """ <manifest:file-entry manifest:full-path="$WHOLESOME_ENTRY" manifest:media-type="$(xml_escape(mimetype))" manifest:size="$size">\n""",
        encryption_data_xml(ed, "  "),
        " </manifest:file-entry>\n</manifest:manifest>")
end

# Rebuild a plain manifest with encryption-data for the entries in `encrypted`
# (path => (EncryptionData, uncompressed size)). Other attributes are kept;
# entries missing from the manifest are added.
function encrypted_manifest(plain_xml::AbstractString, encrypted::AbstractDict)
    root = root_element(plain_xml)
    version = get(local_attrs(root), "version", "1.2")
    io = IOBuffer()
    print(io, MANIFEST_HEAD, "<manifest:manifest xmlns:manifest=\"$NS_MANIFEST\" manifest:version=\"",
          xml_escape(version), "\" xmlns:loext=\"$NS_LOEXT\">\n")
    seen = Set{String}()
    function entry(path, attrs)
        push!(seen, path)
        print(io, " <manifest:file-entry manifest:full-path=\"", xml_escape(path), "\"")
        for (k, v) in attrs                         # qualified names, as in the input
            local_name(k) in ("full-path", "size") && continue
            print(io, " ", k, "=\"", xml_escape(v), "\"")
        end
        if haskey(encrypted, path)
            ed, size = encrypted[path]
            print(io, " manifest:size=\"", size, "\">\n", encryption_data_xml(ed, "  "), " </manifest:file-entry>\n")
        else
            print(io, "/>\n")
        end
    end
    for fe in elements(root)
        local_name(XML.tag(fe)) == "file-entry" || continue
        a = XML.attributes(fe)
        attrs = [String(k) => String(v) for (k, v) in a]
        entry(local_attrs(fe)["full-path"], attrs)
    end
    for path in sort!(collect(keys(encrypted)))
        path in seen || entry(path, ["manifest:media-type" => ""])
    end
    print(io, "</manifest:manifest>")
    return String(take!(io))
end
