# Software bill of materials

[sbom.cdx.json](sbom.cdx.json) is the CycloneDX 1.6 inventory for this
repository. It covers the reviewed source build declarations and the
Linux and Windows executables checked into `bin/`.

- The Makefile and Win32 source configuration name OpenSSL 1.0.1f. The
  Visual Studio x64 configuration points to a separate local OpenSSL
  directory with an unspecified version. The Windows source also
  declares Winsock.
- Each checked-in executable has its own SHA-256 and dependency graph.
  The Linux entries come from the ELF dynamic dependency table, and the
  Windows entries come from the PE import table. OpenSSL version strings
  found in those files are observations. They do not establish the identity
  or provenance of any statically linked library.

The BOM marks the inventory incomplete. The source includes external
build inputs, and the executable files do not establish a full list of
embedded components or their versions. The exact compiler, SDK, operating
system, and transitive dependencies are outside the inventory.

## Updating the inventory

Generation requires Python 3, Git, and `objdump` with ELF and PE support.
It reads binary metadata without building or executing the source or binaries.

1. Stage new or deleted files so Git can report the intended inventory.
2. If a reviewed build input changed, inspect its dependency declarations.
   Update the inventory and source SHA-256 values in `sbom-source.json`
   to reflect what you reviewed. Use `shasum -a 256 <file>` for each changed
   input. Review newly tracked paths and classify them in the generator
   or source input list as appropriate.
3. Run `python3 scripts/sbom.py --write` and commit the updated
   `sbom.cdx.json`. Run `python3 scripts/sbom.py --check` to verify the
   committed inventory matches the tracked inputs.
