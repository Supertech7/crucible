#pragma once

#include "dc/elf.hpp"
#include "dc/ir.hpp"

#include <optional>
#include <string>
#include <vector>

namespace dc {

std::optional<Function> buildFunction(const ElfFile& elf, const ElfSymbol& symbol, std::string& error);

// Effective byte extent of a function symbol: sym.value+size, or — for
// size==0 symbols — the section end clamped to the next symtab function.
uint32_t functionEnd(const ElfFile& elf, const ElfSymbol& symbol);

// Function discovery for stripped ELFs (section headers present, no function
// symbols): recursive traversal from the entry point records direct call and
// external tail-jump targets, then a linear sweep claims the remaining
// executable bytes. Returns synthesized symbols (name "sub_<hex addr>",
// explicit non-overlapping extents) sorted by address.
std::vector<ElfSymbol> discoverFunctions(const ElfFile& elf, std::string& error);

}  // namespace dc
