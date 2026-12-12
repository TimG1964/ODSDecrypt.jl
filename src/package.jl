# ─── ODF package (ZIP) reading and writing ───────────────────────────────────

const ZIP_MAGIC     = UInt8[0x50, 0x4b, 0x03, 0x04]   # "PK\x03\x04"
const MANIFEST_PATH = "META-INF/manifest.xml"
const WHOLESOME_ENTRY = "encrypted-package"

deflate_raw(data::AbstractVector{UInt8}) = transcode(DeflateCompressor, Vector{UInt8}(data))

function inflate_raw(data::AbstractVector{UInt8})
    try
        return transcode(DeflateDecompressor, Vector{UInt8}(data))
    catch e
        e isa CodecZlib.ZlibError || rethrow()
        return nothing
    end
end

function open_package(bytes::Vector{UInt8}, what::AbstractString)
    (length(bytes) >= 4 && bytes[1:4] == ZIP_MAGIC) ||
        error("$what is not an ODF package (missing ZIP signature)")
    try
        return ZipReader(bytes)
    catch e
        error("$what is not a readable ZIP package: $(sprint(showerror, e))")
    end
end

zip_has(r::ZipReader, name) = zip_findlast_entry(r, name) !== nothing

function read_mimetype(r::ZipReader, what::AbstractString)
    zip_has(r, "mimetype") || error("$what is not an ODF package (no mimetype entry)")
    return strip(zip_readentry(r, "mimetype", String))
end

# Write a package: `entries` is a vector of (name, data, how) with how ∈
# (:stored, :deflate, :dir). `mimetype` must come first and stored, per ODF.
function write_package(entries)::Vector{UInt8}
    io = IOBuffer()
    ZipWriter(io) do w
        for (name, data, how) in entries
            if how === :dir
                zip_mkdir(w, name)
            elseif how === :stored
                zip_writefile(w, name, data)
            else
                zip_newfile(w, name; compress=true)
                write(w, data)
                zip_commitfile(w)
            end
        end
    end
    return take!(io)
end
