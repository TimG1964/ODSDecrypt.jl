# Drive LibreOffice (headless, throwaway profile) via run_lo.sh + Module1.xba.
# Local tooling only: needs LibreOffice and Git Bash; not used by the test suite.
#
#   include("test/fixtures/lo.jl")
#   make_fixtures()                       # regenerate test/data/*.ods
#   lo_read([(path, password), ...])      # what LibreOffice sees in each file

using ODSDecrypt, ZipArchives    # run with the package environment active

const LO_DIR = @__DIR__

# ODF DefaultVersion settings: 3 = "latest" (LibreOffice 26.8 default; writes the
# Argon2id + AES-GCM "wholesome" scheme), 4 = ODF 1.2 (per-entry PBKDF2 + AES-CBC)
const SCHEMES = [("wholesome", 3), ("odf12", 4)]

const PASSWORDS = [raw"w23$er3", raw"very$long^password#3245301!", "😀🙂🚲"]

function run_lo(lines::Vector{String})
    out  = joinpath(LO_DIR, "out"); mkpath(out)
    jobs = joinpath(out, "jobs.tsv"); res = joinpath(out, "result.tsv")
    write(jobs, join(lines, "\n") * "\n")              # UTF-8
    rm(res * ".log"; force=true)
    run(`bash $(joinpath(LO_DIR, "run_lo.sh")) $jobs $res`)
    return [split(l, '\t') for l in eachline(res)]
end

fixture_name(scheme, pw) = "$scheme-password-is-$pw.ods"

function make_fixtures(dir = joinpath(LO_DIR, "..", "data"))
    mkpath(dir)
    jobs = String[]
    for (scheme, ver) in SCHEMES, pw in PASSWORDS
        push!(jobs, join(["make", string(ver), abspath(joinpath(dir, fixture_name(scheme, pw))), pw], '\t'))
    end
    run_lo(jobs)
end

# End-to-end compatibility check: encrypt with ODSDecrypt, open with LibreOffice.
# Run with the package environment active (julia --project=. -t auto):
#   include("test/fixtures/lo.jl"); oracle_check()
# Every file must open with its password showing the fixture's cells, and fail
# with a wrong one. Includes ODF 1.2 entries under 1 KiB (checksum covers all of
# the entry) and empty entries.
function oracle_check(dir = joinpath(LO_DIR, "out", "oracle"))
    mkpath(dir)
    src = joinpath(LO_DIR, "..", "data", fixture_name("odf12", PASSWORDS[1]))
    plain = read(decrypt_ods(src, PASSWORDS[1]))
    expected = lo_read([(src, PASSWORDS[1])])[1]
    # the same workbook with extra small/empty/unlisted entries
    r = ZipReader(plain)
    io = IOBuffer()
    ZipWriter(io) do w
        for n in zip_names(r)
            d = zip_readentry(r, n)
            if n == "META-INF/manifest.xml"
                # LibreOffice rejects any package (encrypted or not) with entries
                # its manifest doesn't list, so list the extra ones
                d = Vector{UInt8}(replace(String(d), "</manifest:manifest>" =>
                    join((""" <manifest:file-entry manifest:full-path="$x" manifest:media-type=""/>\n"""
                          for x in ("tiny.xml", "empty.txt", "Misc/extra.bin"))) * "</manifest:manifest>"))
            end
            if endswith(n, "/")
                zip_mkdir(w, n)
            else
                zip_newfile(w, n; compress = n != "mimetype")
                write(w, d); zip_commitfile(w)
            end
        end
        for (n, d) in ("tiny.xml" => b"<a/>", "empty.txt" => UInt8[], "Misc/extra.bin" => rand(UInt8, 5000))
            zip_newfile(w, n; compress = true); write(w, d); zip_commitfile(w)
        end
    end
    mixed = take!(io)
    cases = Tuple{String,String}[]
    for (label, pkg) in ("plain" => plain, "mixed" => mixed), scheme in (:wholesome, :odf12), pw in PASSWORDS
        f = joinpath(dir, "$label-$scheme-$(length(cases)).ods")
        encrypt_ods(pkg, f, pw; scheme)
        push!(cases, (f, pw))
    end
    files = [cases; [(f, pw * "x") for (f, pw) in cases]]
    results = lo_read(files)
    n = length(cases)
    ok = all(results[i] == expected for i in 1:n) && all(results[i] == ["FAIL"] for i in n+1:2n)
    for ((f, pw), res) in zip(files, results)
        println(rpad(basename(f), 24), rpad(pw, 32), res[1], res[1] == "OK" ? (res == expected ? " (cells match)" : " (CELLS DIFFER)") : "")
    end
    println(ok ? "LibreOffice oracle: all $(2n) checks passed" : "LibreOffice oracle: FAILED")
    return ok
end

# One result per (file, password), in order: ["OK", "Sheet1!\$Sheet1.\$A\$1=1", ...] or ["FAIL"].
function lo_read(files)
    res = run_lo([join(["read", abspath(f), pw], '\t') for (f, pw) in files])
    return [String.(r[2:end]) for r in res]
end
