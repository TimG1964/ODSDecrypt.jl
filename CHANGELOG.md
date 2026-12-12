# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [unreleased]

## [v0.1.0](https://github.com/TimG1964/ODSDecrypt.jl/tree/v0.1.0) - 2026-12-12

This is the first experimental version of the package and was largely written by Claude.

- `decrypt_ods(path, password)` decrypts password-protected `.ods` (and other ODF) files to an in-memory plain package. It supports LibreOffice's AES-256-GCM/Argon2id "wholesome" encryption (LibreOffice 24.2+) and ODF 1.2 AES-256-CBC/PBKDF2 encryption.
- `encrypt_ods(input, output, password; scheme = :wholesome)` writes either scheme, producing files that LibreOffice 26.8 opens.
- `ODSDecrypt.Primitives`: pure-Julia BLAKE2b, Argon2id, AES-GCM and PBKDF2, built on Nettle.jl's AES and HMAC.
