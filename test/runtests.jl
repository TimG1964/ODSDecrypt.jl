import ODSDecrypt as OD
using ODSDecrypt: decrypt_ods, encrypt_ods
using ODSDecrypt.Primitives
using Test
using ZipArchives
using Random

const DATA = joinpath(@__DIR__, "data")
@assert isdir(DATA)

# LibreOffice 26.8 fixtures (made by test/fixtures/lo.jl): each scheme × password
const PASSWORDS = [raw"w23$er3", raw"very$long^password#3245301!", "😀🙂🚲"]
const SCHEMES   = ["wholesome", "odf12"]
fixture(scheme, pw) = joinpath(DATA, "$scheme-password-is-$pw.ods")
const FIXTURES  = [(s, pw, fixture(s, pw)) for s in SCHEMES for pw in PASSWORDS]

h = hex2bytes
zipof(x::ZipReader) = x
zipof(x) = ZipReader(x isa IO ? read(seekstart(x)) : x)
content(x) = zip_readentry(zipof(x), "content.xml", String)
manifest(x) = zip_readentry(zipof(x), "META-INF/manifest.xml", String)

# The workbook every fixture holds
function check_workbook(x)
    c = content(x)
    @test occursin("table:name=\"Sheet1\"", c) && occursin("table:name=\"Sheet2\"", c)
    @test occursin("office:value=\"0.546832775750823\"", c)
    @test occursin("office:value=\"0.381845788463574\"", c)
    @test occursin("office:value=\"0.541686223027816\"", c)
    for s in ("kjghfjvila", "ghfjkqwefg", "fhlAWETYUUI", "HFJuwe")
        @test occursin(">$s<", c)
    end
    @test occursin("of:=SUM([.A1:.A4])", c)
    @test occursin("office:value=\"10\"", c)
end

# A plain package to encrypt: the decrypted LibreOffice workbook
const PLAIN = read(decrypt_ods(fixture("wholesome", PASSWORDS[1]), PASSWORDS[1]))

# Same entry names and contents (manifests aside: encryption rewrites them)
function same_entries(a, b)
    ra, rb = zipof(a), zipof(b)
    zip_names(ra) == zip_names(rb) || return false
    return all(n == "META-INF/manifest.xml" || zip_readentry(ra, n) == zip_readentry(rb, n) for n in zip_names(ra))
end

# Build a zip from name => data pairs, mimetype first and stored
function make_zip(entries; mimetype = "application/vnd.oasis.opendocument.spreadsheet")
    io = IOBuffer()
    ZipWriter(io) do w
        mimetype === nothing || zip_writefile(w, "mimetype", Vector{UInt8}(mimetype))
        for (n, d) in entries
            if endswith(n, "/")
                zip_mkdir(w, n)
            else
                zip_newfile(w, n; compress=true); write(w, d); zip_commitfile(w)
            end
        end
    end
    return take!(io)
end

@testset "Primitives: known answers         " begin
    @testset "BLAKE2b (RFC 7693)" begin
        @test blake2b(Vector{UInt8}("abc")) == h("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
        @test blake2b(UInt8[]) == h("786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce")
        data = rand(UInt8, 1000)
        @test blake2b((data[1:300], data[301:end])) == blake2b(data)   # pieces hash as one
        @test length(blake2b(data, 20)) == 20
        @test blake2b(data; key = UInt8[1]) != blake2b(data)
        @test_throws ArgumentError blake2b(data, 65)
    end

    @testset "Argon2id (RFC 9106 §5.3, OpenSSL)" begin
        tag = argon2id(fill(0x01, 32), fill(0x02, 16); t=3, m=32, p=4, taglen=32,
                       secret=fill(0x03, 8), ad=fill(0x04, 12))
        @test tag == h("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        # LibreOffice's parameters; reference from `openssl kdf ... ARGON2ID` (OpenSSL 3.2.3)
        @test argon2id(fill(0x11, 32), fill(0x22, 16); t=3, m=65536, p=4) ==
              h("14a511ec4746a5a36f03df3bdd65f85a327e035d8dfe73513d408718b22f8726")
        @test argon2id(fill(0x11, 32), fill(0x22, 16); t=1, m=4096, p=1) ==
              h("d05f404c153a1f5bf9f0192364bda08a94ba52e3a4fc1758e2a96d531539069e")
        @test_throws ArgumentError argon2id(UInt8[1], fill(0x02, 16); t=1, m=8, p=4)   # m < 8p
        @test_throws ArgumentError argon2id(UInt8[1], fill(0x02, 4); t=1, m=32, p=1)   # short salt
    end

    @testset "AES-256-GCM (NIST test cases 13, 14, 16)" begin
        c, t = aes_gcm_encrypt(zeros(UInt8, 32), zeros(UInt8, 12), UInt8[])
        @test isempty(c) && t == h("530f8afbc74536b9a963b4f1c4cb738b")
        c, t = aes_gcm_encrypt(zeros(UInt8, 32), zeros(UInt8, 12), zeros(UInt8, 16))
        @test c == h("cea7403d4d606b6e074ec5d3baf39d18") && t == h("d0d1c8a799996bf0265b98b5d48ab919")
        K  = h("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
        IV = h("cafebabefacedbaddecaf888")
        P  = h("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
        A  = h("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        c, t = aes_gcm_encrypt(K, IV, P; aad = A)
        @test c == h("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")
        @test t == h("76fc6ece0f4e1768cddf8853bb2d551b")
        @test aes_gcm_decrypt(K, IV, c, t; aad = A) == P
        bad = copy(t); bad[1] ⊻= 0x01
        @test aes_gcm_decrypt(K, IV, c, bad; aad = A) === nothing
        @test aes_gcm_decrypt(K, IV, c, t) === nothing                     # AAD missing
        big = rand(UInt8, 3_000_017)                                        # many blocks, ragged end
        c, t = aes_gcm_encrypt(K, IV, big)
        @test aes_gcm_decrypt(K, IV, c, t) == big
    end

    @testset "PBKDF2-HMAC-SHA1 (RFC 6070)" begin
        @test pbkdf2("SHA1", b"password", b"salt", 1, 20) == h("0c60c80f961f0e71f3a9b524af6012062fe037a6")
        @test pbkdf2("SHA1", b"password", b"salt", 4096, 20) == h("4b007901b765489abead49d926f721d065a429c1")
        @test pbkdf2("SHA1", b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 25) ==
              h("3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")
        @test_throws ArgumentError pbkdf2("SHA1", b"p", b"s", 0, 20)
    end

    @testset "constant-time compare" begin
        @test consttime_equal(UInt8[1, 2], UInt8[1, 2])
        @test !consttime_equal(UInt8[1, 2], UInt8[1, 3])
        @test !consttime_equal(UInt8[1], UInt8[1, 2])
    end
end

@testset "Decrypt LibreOffice files         " begin
    for (scheme, pw, path) in FIXTURES
        @testset "$scheme, password $pw" begin
            @test isfile(path)
            buf = decrypt_ods(path, pw)
            @test buf isa IOBuffer
            check_workbook(buf)
            r = zipof(buf)
            @test zip_names(r)[1] == "mimetype"
            @test zip_compression_method(r, 1) == 0                     # stored, per ODF
            @test zip_readentry(r, "mimetype", String) == "application/vnd.oasis.opendocument.spreadsheet"
            m = manifest(buf)
            @test !occursin("encryption-data", m) && !occursin("manifest:size", m)
        end
    end

    @testset "fixture schemes are what they claim" begin
        @test occursin("argon2id", manifest(read(fixture("wholesome", PASSWORDS[1]))))
        @test occursin("aes256-gcm", manifest(read(fixture("wholesome", PASSWORDS[1]))))
        @test occursin("PBKDF2", manifest(read(fixture("odf12", PASSWORDS[1]))))
        @test occursin("aes256-cbc", manifest(read(fixture("odf12", PASSWORDS[1]))))
    end

    @testset "returned buffer is fresh/seekable" begin
        io = decrypt_ods(fixture("odf12", PASSWORDS[1]), PASSWORDS[1])
        @test position(io) == 0
        b1 = read(io); seekstart(io)
        @test read(io) == b1
    end
end

@testset "Error handling                    " begin
    for scheme in SCHEMES
        @testset "wrong password ($scheme)" begin
            @test_throws ErrorException decrypt_ods(fixture(scheme, PASSWORDS[1]), "definitely-wrong")
            @test_throws ErrorException decrypt_ods(fixture(scheme, "😀🙂🚲"), "😀🙂🚗")     # near-miss emoji
            @test_throws ErrorException decrypt_ods(fixture(scheme, PASSWORDS[1]), "")
        end
    end

    @testset "error messages" begin
        msg(f) = try f(); "" catch e; e isa ErrorException ? e.msg : string(e) end
        @test occursin("Incorrect password", msg(() -> decrypt_ods(fixture("wholesome", PASSWORDS[1]), "x")))
        tmp = mktempdir()
        write(joinpath(tmp, "plain.ods"), PLAIN)
        @test occursin("not password-protected", msg(() -> decrypt_ods(joinpath(tmp, "plain.ods"), "x")))
        @test occursin("ZIP signature", msg(() -> decrypt_ods(@__FILE__, "x")))
    end

    @testset "not a zip / missing file" begin
        @test_throws ErrorException decrypt_ods(@__FILE__, "irrelevant")
        @test_throws SystemError decrypt_ods(joinpath(DATA, "nope.ods"), "x")
    end

    @testset "tampered data" begin
        tmp = mktempdir()
        for scheme in SCHEMES
            bytes = read(fixture(scheme, PASSWORDS[1]))
            r = ZipReader(bytes)
            name = scheme == "wholesome" ? "encrypted-package" : "content.xml"
            i = findfirst(==(name), zip_names(r))
            off = zip_entry_data_offset(r, i) + 200           # inside the stored ciphertext
            bytes[off+1] ⊻= 0x01
            f = joinpath(tmp, "tampered-$scheme.ods"); write(f, bytes)
            @test_throws Exception decrypt_ods(f, PASSWORDS[1])   # CRC, tag or deflate error
        end
    end

    @testset "legacy Blowfish files are rejected clearly" begin
        legacy = """<?xml version="1.0" encoding="UTF-8"?>
            <manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
             <manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/>
             <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml" manifest:size="10">
              <manifest:encryption-data manifest:checksum-type="SHA1/1K" manifest:checksum="AAAA">
               <manifest:algorithm manifest:algorithm-name="Blowfish CFB" manifest:initialisation-vector="AAAAAAAAAAA="/>
               <manifest:key-derivation manifest:key-derivation-name="PBKDF2" manifest:key-size="16" manifest:iteration-count="1024" manifest:salt="AAAAAAAAAAAAAAAAAAAAAA=="/>
              </manifest:encryption-data>
             </manifest:file-entry>
            </manifest:manifest>"""
        f = joinpath(mktempdir(), "legacy.ods")
        write(f, make_zip(["content.xml" => rand(UInt8, 16), "META-INF/manifest.xml" => Vector{UInt8}(legacy)]))
        err = try decrypt_ods(f, "x"); nothing catch e; e end
        @test err isa ErrorException && occursin("legacy", err.msg) && occursin("Blowfish", err.msg)
    end
end

@testset "encrypt_ods                       " begin
    tmp = mktempdir()
    plain = joinpath(tmp, "plain.ods"); write(plain, PLAIN)

    @testset "round trip ($scheme)" for scheme in (:wholesome, :odf12)
        enc = joinpath(tmp, "enc-$scheme.ods")
        @test encrypt_ods(plain, enc, "s3cret! ü 😀"; scheme) === nothing
        back = read(decrypt_ods(enc, "s3cret! ü 😀"))
        @test same_entries(back, PLAIN)
        scheme === :wholesome && @test back == PLAIN                     # byte-identical package
        check_workbook(back)
        @test_throws ErrorException decrypt_ods(enc, "wrong")
    end

    @testset "default scheme is wholesome" begin
        enc = joinpath(tmp, "default.ods")
        encrypt_ods(plain, enc, "pw")
        @test zip_names(zipof(read(enc))) == ["mimetype", "encrypted-package", "META-INF/manifest.xml"]
    end

    @testset "LibreOffice fixtures -> decrypt -> re-encrypt -> decrypt" begin
        for (scheme, pw, path) in FIXTURES, out_scheme in (:wholesome, :odf12)
            dec = read(decrypt_ods(path, pw))
            enc = joinpath(tmp, "re-$scheme-$out_scheme.ods")
            encrypt_ods(dec, enc, pw * "-new"; scheme = out_scheme)
            again = read(decrypt_ods(enc, pw * "-new"))
            @test same_entries(again, dec)
            @test_throws ErrorException decrypt_ods(enc, pw)            # old password no longer works
        end
        # decrypt result fed straight back in, as an IOBuffer
        enc = joinpath(tmp, "direct.ods")
        encrypt_ods(decrypt_ods(fixture("odf12", PASSWORDS[1]), PASSWORDS[1]), enc, "new")
        check_workbook(decrypt_ods(enc, "new"))
    end

    @testset "wholesome output matches LibreOffice's layout" begin
        out = IOBuffer(); encrypt_ods(PLAIN, out, "pw"; scheme = :wholesome)
        r = zipof(take!(out))
        @test zip_names(r) == ["mimetype", "encrypted-package", "META-INF/manifest.xml"]
        @test zip_compression_method(r, 1) == 0 && zip_compression_method(r, 2) == 0
        m = zip_readentry(r, "META-INF/manifest.xml", String)
        p = only(OD.parse_manifest(m))
        @test first(p) == "encrypted-package"
        ed = last(p)
        @test ed.algorithm == OD.ALG_AES256_GCM && ed.kdf == OD.KDF_ARGON2ID
        @test ed.argon2 == (3, 65536, 4) && ed.key_size == 32 && length(ed.salt) == 16
        @test ed.start_key_alg == OD.START_SHA256_ENC && ed.checksum === nothing
        @test length(ed.iv) == 12 && zip_readentry(r, "encrypted-package")[1:12] == ed.iv
        @test occursin("manifest:size=\"$(length(PLAIN))\"", m)
        @test occursin("manifest:media-type=\"application/vnd.oasis.opendocument.spreadsheet\"", m)
    end

    @testset "odf12 output matches LibreOffice's layout" begin
        out = IOBuffer(); encrypt_ods(PLAIN, out, "pw"; scheme = :odf12)
        r = zipof(take!(out))
        @test zip_names(r) == zip_names(zipof(PLAIN))
        @test zip_names(r)[1] == "mimetype" && zip_compression_method(r, 1) == 0
        eds = Dict(OD.parse_manifest(manifest(r)))
        for n in zip_names(r)
            if n == "mimetype" || endswith(n, "/") || startswith(n, "META-INF/")
                @test get(eds, n, nothing) === nothing
            else
                ed = eds[n]
                @test ed.algorithm == OD.ALG_AES256_CBC && ed.kdf == OD.KDF_PBKDF2
                @test ed.iterations == 100_000 && ed.key_size == 32 && ed.start_key_alg == OD.START_SHA256_DSIG
                @test length(ed.iv) == 16 && length(ed.salt) == 16 && length(ed.checksum) == 32
                @test zip_compression_method(r, findfirst(==(n), zip_names(r))) == 0
            end
        end
        encrypted = [v for v in values(eds) if v !== nothing]
        @test allunique([e.salt for e in encrypted]) && allunique([e.iv for e in encrypted])
        @test occursin("manifest:full-path=\"/\" manifest:version=\"1.4\"", manifest(r))
    end

    @testset "small, empty, large and unlisted entries" begin
        base = zipof(PLAIN)
        entries = [n => zip_readentry(base, n) for n in zip_names(base) if n != "mimetype"]
        push!(entries, "tiny.xml" => Vector{UInt8}("<a/>"), "empty.txt" => UInt8[],
                       "Pictures/big.bin" => rand(UInt8, 2_500_000))           # not in the manifest
        pkg = make_zip(entries)
        for scheme in (:wholesome, :odf12)
            out = IOBuffer(); encrypt_ods(pkg, out, "pw"; scheme)
            f = joinpath(tmp, "mixed-$scheme.ods"); write(f, take!(out))
            back = read(decrypt_ods(f, "pw"))
            @test same_entries(back, pkg)
            scheme === :odf12 && @test occursin("manifest:full-path=\"Pictures/big.bin\"", manifest(read(f)))
        end
    end

    @testset "input and output forms" begin
        for input in (plain, PLAIN, IOBuffer(PLAIN))
            out = IOBuffer()
            encrypt_ods(input, out, "pw")
            f = joinpath(tmp, "forms.ods"); write(f, take!(out))
            @test read(decrypt_ods(f, "pw")) == PLAIN
        end
        inplace = joinpath(tmp, "inplace.ods")            # output may overwrite the input
        cp(plain, inplace; force=true)
        encrypt_ods(inplace, inplace, "pw")
        @test read(decrypt_ods(inplace, "pw")) == PLAIN
    end

    @testset "IO input position" begin
        enc = joinpath(tmp, "io_pos.ods")
        buf = IOBuffer(); write(buf, PLAIN)               # just written: position at end
        @test position(buf) == length(PLAIN)
        encrypt_ods(buf, enc, "pw")
        @test read(decrypt_ods(enc, "pw")) == PLAIN
        open(plain) do io                                 # IOStream part-way through
            read(io, 100)
            encrypt_ods(io, enc, "pw")
        end
        @test read(decrypt_ods(enc, "pw")) == PLAIN
        pipe = PipeBuffer(); write(pipe, UInt8[0xff, 0xff]); write(pipe, PLAIN)
        read(pipe, 2)                                     # non-seekable: from current position
        encrypt_ods(pipe, enc, "pw")
        @test read(decrypt_ods(enc, "pw")) == PLAIN
    end

    @testset "fresh salts, IVs and keys every time" begin
        for scheme in (:wholesome, :odf12)
            o1, o2 = IOBuffer(), IOBuffer()
            encrypt_ods(PLAIN, o1, "pw"; scheme); encrypt_ods(PLAIN, o2, "pw"; scheme)
            @test take!(o1) != take!(o2)
        end
    end

    @testset "invalid input" begin
        @test_throws ErrorException encrypt_ods(Vector{UInt8}("not a zip"), IOBuffer(), "pw")
        @test_throws ErrorException encrypt_ods(UInt8[0x50, 0x4b], IOBuffer(), "pw")
        @test_throws ErrorException encrypt_ods(make_zip(["a.xml" => UInt8[1]]; mimetype = nothing), IOBuffer(), "pw")
        @test_throws ErrorException encrypt_ods(PLAIN, IOBuffer(), "pw"; scheme = :blowfish)
        # odf12 needs a manifest to record the encryption in
        @test_throws ErrorException encrypt_ods(make_zip(["content.xml" => UInt8[1]]), IOBuffer(), "pw"; scheme = :odf12)
        for scheme in SCHEMES                             # already encrypted
            err = try encrypt_ods(fixture(scheme, PASSWORDS[1]), IOBuffer(), "pw"); nothing catch e; e end
            @test err isa ErrorException && occursin("already encrypted", err.msg)
        end
    end
end

@testset "Internal helpers                  " begin
    @testset "W3C padding" begin
        rng = Random.Xoshiro(1)
        for n in (0, 1, 15, 16, 17, 1000)
            d = rand(UInt8, n)
            p = OD.w3c_pad(d, rng)
            @test length(p) % 16 == 0 && length(p) > n && p[end] == length(p) - n
            @test OD.w3c_unpad(p) == d
        end
        @test OD.w3c_unpad(UInt8[]) === nothing
        @test OD.w3c_unpad([zeros(UInt8, 15); 0x00]) === nothing     # count 0
        @test OD.w3c_unpad([zeros(UInt8, 15); 0x11]) === nothing     # count 17
        @test OD.w3c_unpad(zeros(UInt8, 5)) === nothing              # not block aligned
    end

    @testset "start key" begin
        @test OD.start_key(OD.START_SHA256_DSIG, "pw") == OD.sha256("pw")
        @test OD.start_key(OD.START_SHA256_ENC, "😀") == OD.sha256(Vector{UInt8}("😀"))
        @test_throws ErrorException OD.start_key(OD.START_SHA1, "pw")
        @test_throws ErrorException OD.start_key("md5", "pw")
    end

    @testset "plain_manifest" begin
        m = manifest(read(fixture("odf12", PASSWORDS[1])))
        p = OD.plain_manifest(m)
        @test !occursin("encryption-data", p) && !occursin("size=", p)
        @test occursin("<manifest:file-entry manifest:full-path=\"content.xml\" manifest:media-type=\"text/xml\"/>", p)
        @test all(isnothing ∘ last, OD.parse_manifest(p))
        @test first.(OD.parse_manifest(p)) == first.(OD.parse_manifest(m))
    end

    @testset "deflate round trip" begin
        d = rand(UInt8, 10_000)
        @test OD.inflate_raw(OD.deflate_raw(d)) == d
        @test OD.inflate_raw(UInt8[0xff, 0xff, 0xff]) === nothing
    end
end
