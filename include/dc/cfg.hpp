#pragma once

#include "dc/program_view.hpp"
#include "dc/ir.hpp"
#include "dc/result.hpp"

#include <optional>
#include <string>
#include <vector>

namespace dc {

// Fallible: Result::error describes why the function could not be built
// (unaligned/invalid extent, undecodable entry, empty block list).
Result<Function> buildFunction(const ProgramView& view, const ElfSymbol& symbol);

// Effective byte extent of a function symbol: sym.value+size, or — for
// size==0 symbols — the section end clamped to the next symtab function.
Addr functionEnd(const ProgramView& view, const ElfSymbol& symbol);

// Function discovery for stripped images (section headers present, no
// function symbols): recursive traversal from the entry point records
// direct call and external tail-jump targets, then a linear sweep claims
// the remaining executable bytes. Returns synthesized symbols (name
// "sub_<hex addr>", explicit non-overlapping extents) sorted by address.
// Infallible in practice (an empty vector means "nothing discovered"),
// but Result keeps the signature uniform with buildFunction.
Result<std::vector<ElfSymbol>> discoverFunctions(const ProgramView& view);

}  // namespace dc
