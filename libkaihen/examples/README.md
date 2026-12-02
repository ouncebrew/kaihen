# Reading RO-admitted FS code regions

[`fs_code_regions.c`](fs_code_regions.c) visits a caller-specified, page-aligned
range of the live FS process using `ouncehenQueryFsMemory` and
`ouncehenReadFsCode`. It invokes a caller callback with each successful
64 KiB-or-smaller read and reports the number of skipped regions. The caller
must supply a borrowed handle for the FS process and an authorized
`ro:dmnt` session; obtaining those is outside this example.

The reader skips non-code mappings and mappings with nonzero attributes,
matching RO's `checkCodeBlock` admission rule. It stops on the first failed
read rather than filling the gap. A successful return therefore covers only
the admitted code regions in the requested interval. It is **not** a full
FS image export: the current RO interface excludes attribute-protected
code and does not expose arbitrary FS data or secure-world key material.

The example does not change the FS process or the RO service. The callback
decides how to consume bytes; avoid treating a callback checksum as proof
of firmware version or a complete process image.
