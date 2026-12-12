# ODSDecrypt.jl

[![CI][ci-img]][ci-url]
[![codecov][codecov-img]][codecov-url]
[![License][license-img]](LICENSE)

[ci-img]: https://img.shields.io/github/actions/workflow/status/TimG1964/ODSDecrypt.jl/ci.yml?branch=main&event=push&style=flat-square&logo=githubactions&logoColor=white&labelColor=475569&label=CI
[ci-url]: https://github.com/TimG1964/ODSDecrypt.jl/actions/workflows/ci.yml?query=branch%3Amain
[codecov-img]: https://img.shields.io/codecov/c/github/TimG1964/ODSDecrypt.jl/main?style=flat-square&logo=codecov&logoColor=white&labelColor=475569&label=codecov
[codecov-url]: https://codecov.io/gh/TimG1964/ODSDecrypt.jl
[license-img]: https://img.shields.io/badge/license-MIT-0284C7?style=flat-square&logo=readme&logoColor=white&labelColor=475569

An experimental package to read and write password-encrypted OpenDocument
spreadsheets (`.ods`) as LibreOffice does.

It was written largely by Claude. It reads and writes files that LibreOffice
26.8 opens, but it has not been extensively tested.

## Requirements

* Julia v1.10 or higher

* Linux, macOS or Windows.

## Installation

From a Julia session, run:

```julia
julia> using Pkg

julia> Pkg.add("ODSDecrypt")
```

## Usage

This package offers two public functions:

```julia
    decrypt_ods(filename::String, password::String)
    encrypt_ods(input, output, password::AbstractString; scheme = :wholesome)
```

Both work on any OpenDocument package (`.ods`, `.odt`, `.odp`, ...), not only
spreadsheets.

### Decrypting

`decrypt_ods` returns an `IOBuffer` holding the plain, unencrypted `.ods`
package, positioned at the start. Pass it to any ODS reader that accepts an
`IO`, or write it to disk:

```julia
julia> using ODSDecrypt

julia> buf = decrypt_ods("protected.ods", "secret")

julia> write("plain.ods", buf)
```

A wrong password raises an error and returns nothing.

### Encrypting

`encrypt_ods` password-protects an `.ods` file so that LibreOffice will prompt
for the password when opening it.
- `input` may be a file path, a byte vector or an `IO`.
- `output` may be a file path or an `IO`, and may be the same path as `input`.

```julia
julia> encrypt_ods("plain.ods", "protected.ods", "secret")

julia> decrypt_ods("protected.ods", "secret")
```

A seekable `IO` is always read from the start, so a buffer that has just been
written to can be encrypted without rewinding it first. That means a workbook
never has to exist unencrypted on disk:

```julia
julia> buf = IOBuffer()

julia> write(buf, ods_bytes)    # e.g. a workbook saved to memory by an ODS writer

julia> encrypt_ods(buf, "protected.ods", "secret")
```

A decrypted buffer can be re-encrypted directly, e.g. to change a password:

```julia
julia> encrypt_ods(decrypt_ods("protected.ods", "secret"), "protected.ods", "new secret")
```

### Encryption schemes

LibreOffice has used two password-encryption schemes. `decrypt_ods` reads both,
and `encrypt_ods` writes either:

| `scheme` | What it is | Who can open it |
|---|---|---|
| `:wholesome` (default) | LibreOffice 24.2+ default. The whole package is encrypted as one block with AES-256-GCM; the key is derived with Argon2id (3 passes, 64 MiB, 4 lanes). File names and sizes are hidden too. | LibreOffice 24.2 and later |
| `:odf12` | ODF 1.2 standard encryption. Each file in the package is encrypted separately with AES-256-CBC; the key is derived with PBKDF2-SHA1 (100,000 iterations). | Older LibreOffice and OpenOffice versions, and other ODF applications |

The legacy Blowfish encryption written by OpenOffice.org and by ODF 1.0/1.1 is
not supported. To use such a file, open it in LibreOffice and save it again.

## Implementation notes

Argon2id, BLAKE2b, AES-GCM and PBKDF2 are not available in any maintained Julia
package. They are implemented in the self-contained submodule
`ODSDecrypt.Primitives`, which is checked against the RFC 7693, RFC 9106, NIST
SP 800-38D and RFC 6070 test vectors and against OpenSSL. AES and HMAC come from
[Nettle.jl](https://github.com/JuliaCrypto/Nettle.jl).

The test files in `test/data` were written by LibreOffice 26.8. The scripts in
`test/fixtures` regenerate them, and also check that LibreOffice opens files
written by `encrypt_ods`. Those scripts need a local LibreOffice installation and
are not run by the test suite.

## See Also

* [OpenDocumentSpreadsheets.jl](https://github.com/TimG1964/OpenDocumentSpreadsheets.jl):
  read, write and edit OpenDocument spreadsheets.

* [XLSX.jl](https://github.com/JuliaData/XLSX.jl): read, write and edit Excel `.xlsx` files.

* [XLSXDecrypt.jl](https://github.com/TimG1964/XLSXDecrypt.jl): the same API as
  this package, for password-encrypted Excel `.xlsx` files.

## Source Code

The source code for this package is hosted at
[https://github.com/TimG1964/ODSDecrypt.jl](https://github.com/TimG1964/ODSDecrypt.jl).

## License

The source code for the package **ODSDecrypt.jl** is licensed under
the [MIT License](https://raw.githubusercontent.com/TimG1964/ODSDecrypt.jl/main/LICENSE).

## Getting Help

If you're having any trouble, have any questions about this package
or want to ask for a new feature,
just open a new [issue](https://github.com/TimG1964/ODSDecrypt.jl/issues).

## Contributing

Contributions are always welcome!

To contribute, fork the project from [GitHub](https://github.com/TimG1964/ODSDecrypt.jl)
and send a Pull Request.
