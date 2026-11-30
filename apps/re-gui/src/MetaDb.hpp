#pragma once

// dc-funcmeta v1 database support for the Signatures dock — the GUI
// half of --meta-export/--meta-import (src/cli/metadb.cpp).
//
// The format is JSON lines: a {"format":"dc-funcmeta","version":1}
// header followed by one object per function carrying a resig masked
// byte pattern (pat/mask hex), name, source addr/size, arch id and
// CRC-16. The loader below mirrors loadMetaDbFile() field-for-field;
// matching itself reuses dc::matchResig (the same engine --meta-import
// drives through matchSigCorpusAny).
//
// The CLI-side helpers this file reimplements (they live in
// src/cli/heuristics.cpp + metadb.cpp and are NOT linked into the GUI
// target):
//   * isSigFallbackName  -> isFallbackFuncName (plus the GUI inventory's
//     own "sub_0x<hex>" synthesized spelling)
//   * isGeneratedSymbolName -> isGeneratedDbName
//   * metaExportableName -> metaExportableName
// Rename semantics stay identical to --meta-import: only synthesized
// fallback spellings are upgraded; every explicit naming channel
// (symbol table, DWARF, --rename, session overrides) wins.

#include "dc/resig.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace funmeta {

// Parses a dc-funcmeta v1 JSON-lines file into a ResigBundle ready for
// dc::matchResig. Fails (Result::error) on unreadable files, a bad
// header, malformed rows, oversize patterns/names, or wrong types —
// same caps as the CLI loader (1M entries, 4KiB pattern, 1KiB name).
dc::Result<dc::ResigBundle> loadFuncMetaDb(const std::string& path);

// True when `name` is a synthesized fallback spelling for `addr`:
// "entry", "sub_<hex>", "sub_0x<hex>" (the GUI inventory spelling), or
// "sub_<dec>" — the CLI's isSigFallbackName rule plus the GUI form.
// Anything else is an explicit name and always wins over a DB match.
bool isFallbackFuncName(const std::string& name, dc::Addr addr);

// True when `name` sits in a generated namespace (ABI/FP register
// spellings, tmp_*/local_*/csr*/dc_* prefixes, str_<hex>/sub_<hex>
// emitter globals, <base>_<digits> SSA splits) — the CLI's
// isGeneratedSymbolName ported to libdc primitives.
bool isGeneratedDbName(const std::string& name);

// --meta-export's name gate: only real recovered names cross binaries.
bool metaExportableName(const std::string& name, dc::Addr addr);

// Lowercase hex of raw bytes (the pat/mask field encoding).
std::string hexEncode(const std::vector<uint8_t>& v);

}  // namespace funmeta
