// --retypes CLI integration tests: the archive -> --type vocabulary and
// struct-override helpers in src/cli/callgraph.cpp (loadRetypesFile,
// buildRetypeVocab, resolveTypeToken, parseSigOverride, retypeStructOverride).
// The clidetail sources under test are compiled directly into this
// executable (callgraph.cpp + its output.cpp printList dep) — see the
// CMakeLists EOF block.

#include "../src/cli/cli_internal.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

namespace {

int failures = 0;

#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

using namespace dc::clidetail;

// A small header exercising typedefs, a named struct with a bitfield,
// a union, and a function prototype (FuncProto records must parse but
// stay unapplied — they carry no name/address binding).
const char* kHeader = R"hdr(
typedef unsigned int my_uint;
typedef struct Point Point;
struct Point { int x; int y; unsigned flags : 3; };
union Word { unsigned u; int i; };
int add(int a, int b);
)hdr";

dc::RetypesArchive makeArchive() {
    auto bytes = dc::retypesFromCHeader(kHeader);
    CHECK(bytes);
    auto arch = dc::parseRetypes(*bytes);
    CHECK(arch);
    return std::move(arch.value);
}

}  // namespace

int main() {
    dc::RetypesArchive arch = makeArchive();

    // -- vocabulary -----------------------------------------------------
    RetypeVocab vocab;
    buildRetypeVocab(arch, vocab);
    CHECK(vocab.archive == &arch);

    std::string canon;
    dc::TypeId tid = dc::kInvalidTypeId;

    // Builtin names still resolve, with or without the archive.
    CHECK(resolveTypeToken("int32_t", nullptr, canon));
    CHECK(canon == "int32_t");
    CHECK(resolveTypeToken("uint8_t*", &vocab, canon));
    CHECK(canon == "uint8_t *");

    // Typedef alias: bare name and pointer suffix.
    CHECK(resolveTypeToken("my_uint", &vocab, canon, &tid));
    CHECK(canon == "my_uint");
    CHECK(tid != dc::kInvalidTypeId);
    CHECK(arch.tf.kind(tid) == dc::TypeKind::Typedef);
    CHECK(resolveTypeToken("my_uint*", &vocab, canon, &tid));
    CHECK(canon == "my_uint *");

    // Struct tag vs the `typedef struct Point Point` alias: the typedef
    // wins the bare name (C namespace rule, matching RetypesArchive::find).
    CHECK(resolveTypeToken("Point", &vocab, canon, &tid));
    CHECK(canon == "Point");
    CHECK(arch.tf.kind(tid) == dc::TypeKind::Typedef);
    // The explicit "struct Point" spelling still reaches the tag.
    CHECK(resolveTypeToken("struct Point", &vocab, canon, &tid));
    CHECK(canon == "struct Point");
    CHECK(arch.tf.kind(tid) == dc::TypeKind::Struct);
    CHECK(resolveTypeToken("structPoint*", &vocab, canon));
    CHECK(canon == "struct Point *");
    CHECK(resolveTypeToken("Point**", &vocab, canon));
    CHECK(canon == "Point * *");

    // Union tag.
    CHECK(resolveTypeToken("Word", &vocab, canon));
    CHECK(canon == "union Word");

    // Unknown names still fail.
    CHECK(!resolveTypeToken("NoSuchType", &vocab, canon));
    CHECK(!resolveTypeToken("Point[", &vocab, canon));
    CHECK(!resolveTypeToken("*", &vocab, canon));

    // -- parseSigOverride with the vocabulary ----------------------------
    dc::SigOverride ov;
    std::string err;
    std::vector<dc::TypeId> pts;
    CHECK(parseSigOverride("my_uint(Point *,int32_t)", ov, err, &vocab,
                           &pts));
    CHECK(err.empty());
    CHECK(ov.hasRetType && ov.retType == "my_uint");
    CHECK(ov.hasParams && ov.params.size() == 2);
    CHECK(ov.params[0] == "Point *");
    CHECK(ov.params[1] == "int32_t");
    CHECK(pts.size() == 2);
    CHECK(pts[1] == dc::kInvalidTypeId);  // builtin -> no archive id

    // Without a vocab the same spec must fail (archive names unknown).
    dc::SigOverride ov2;
    CHECK(!parseSigOverride("my_uint(Point *)", ov2, err));

    // -- retypeStructOverride ---------------------------------------------
    dc::StructOverride so;
    // The Point* param id resolves through ptr -> struct.
    CHECK(retypeStructOverride(arch, pts[0], so));
    CHECK(so.name == "Point");
    CHECK(so.members.size() == 3);
    // Byte members: x@0, y@4 (int32 each on the header's LP64 layout).
    CHECK(so.members[0].name == "x" && so.members[0].offset == 0);
    CHECK(so.members[1].name == "y" && so.members[1].offset == 4);
    // flags is a 3-bit bitfield at bit offset 64.
    CHECK(so.members[2].name == "flags");
    CHECK(so.members[2].bitSize == 3);
    CHECK(so.members[2].bitOffset == 64);

    // Non-aggregate and invalid ids produce no override.
    dc::StructOverride no;
    CHECK(!retypeStructOverride(arch, pts[1], no));
    CHECK(!retypeStructOverride(arch, dc::kInvalidTypeId, no));

    // A typedef directly naming the struct also resolves.
    dc::TypeId ptId = dc::kInvalidTypeId;
    CHECK(resolveTypeToken("Point", &vocab, canon, &ptId));
    dc::StructOverride so2;
    CHECK(retypeStructOverride(arch, ptId, so2));
    CHECK(so2.name == "Point");

    // -- dwarfStructOverrideForSpelling ------------------------------------
    // Synthetic DWARF lattice: named struct/union tags in DwarfTypes::byName
    // recover the same StructOverride shape when a recovered spelling names
    // them (`struct Point *`). The helper is what pipeline.cpp/imagepipe.cpp
    // seed for functions with no param/local DIE coverage.
    dc::DwarfTypes dt;
    const dc::TypeId i32s = dt.tf.getInt(32, true);
    const dc::TypeId i32u = dt.tf.getInt(32, false);
    {
        std::vector<dc::StructMember> mem;
        dc::StructMember x;
        x.name = "x";
        x.type = i32s;
        x.offsetBits = 0;
        dc::StructMember y;
        y.name = "y";
        y.type = i32s;
        y.offsetBits = 32;
        dc::StructMember fl;
        fl.name = "flags";
        fl.type = i32u;
        fl.offsetBits = 64;
        fl.bitWidth = 3;
        mem.push_back(x);
        mem.push_back(y);
        mem.push_back(fl);
        dt.byName["Point"] = dt.tf.getStruct("Point", std::move(mem));
    }
    {
        std::vector<dc::StructMember> mem;
        dc::StructMember u;
        u.name = "u";
        u.type = i32u;
        u.offsetBits = 0;
        dc::StructMember i;
        i.name = "i";
        i.type = i32s;
        i.offsetBits = 0;
        mem.push_back(u);
        mem.push_back(i);
        dt.byName["Word"] = dt.tf.getUnion("Word", std::move(mem));
    }
    {
        std::vector<dc::StructMember> mem;
        dc::StructMember p;
        p.name = "p";
        p.type = dt.tf.getPointer(i32u);
        p.offsetBits = 0;
        mem.push_back(p);
        dt.byName["Box"] = dt.tf.getStruct("Box", std::move(mem));
    }
    dt.byName["Fwd"] = dt.tf.getIncompleteStruct("Fwd");
    dt.byName["Empty"] = dt.tf.getStruct("Empty", {});

    dc::StructOverride dso;
    // struct keyword + single pointer -> tag layout with real members.
    CHECK(dwarfStructOverrideForSpelling(dt, "struct Point *", 32, dso));
    CHECK(dso.name == "Point");
    CHECK(dso.members.size() == 3);
    CHECK(dso.members[0].name == "x" && dso.members[0].offset == 0 &&
          dso.members[0].width == 4);
    CHECK(dso.members[1].name == "y" && dso.members[1].offset == 4);
    CHECK(dso.members[2].name == "flags");
    CHECK(dso.members[2].bitOffset == 64);
    CHECK(dso.members[2].bitSize == 3);
    CHECK(dso.members[2].offset == 8);

    // Bare tag spelling and union keyword both resolve through byName.
    CHECK(dwarfStructOverrideForSpelling(dt, "Point*", 32, dso));
    CHECK(dso.name == "Point");
    CHECK(dwarfStructOverrideForSpelling(dt, "union Word *", 32, dso));
    CHECK(dso.name == "Word");
    CHECK(dso.members.size() == 2);

    // Exact tag: `struct Word` must not borrow the union tag, and pointer
    // member widths follow the target pointer size.
    CHECK(!dwarfStructOverrideForSpelling(dt, "struct Word *", 32, dso));
    CHECK(dwarfStructOverrideForSpelling(dt, "struct Box *", 32, dso));
    CHECK(dso.members[0].width == 4);
    dc::StructOverride dso64;
    CHECK(dwarfStructOverrideForSpelling(dt, "struct Box *", 64, dso64));
    CHECK(dso64.members[0].width == 8);

    // Rejected: by-value aggregate, multi-pointer, enum keyword, unknown
    // tag, forward-declared and memberless aggregates.
    CHECK(!dwarfStructOverrideForSpelling(dt, "struct Point", 32, dso));
    CHECK(!dwarfStructOverrideForSpelling(dt, "struct Point **", 32, dso));
    CHECK(!dwarfStructOverrideForSpelling(dt, "enum Point *", 32, dso));
    CHECK(!dwarfStructOverrideForSpelling(dt, "struct Missing *", 32, dso));
    CHECK(!dwarfStructOverrideForSpelling(dt, "struct Fwd *", 32, dso));
    CHECK(!dwarfStructOverrideForSpelling(dt, "struct Empty *", 32, dso));
    CHECK(!dwarfStructOverrideForSpelling(dt, "int32_t *", 32, dso));

    // -- loadRetypesFile round-trip ----------------------------------------
    auto ser = dc::serializeRetypes(arch.tf);
    CHECK(ser);
    const auto tmp =
        std::filesystem::temp_directory_path() / "dc_retypes_cli_test.bin";
    {
        std::ofstream out(tmp, std::ios::binary);
        out.write(reinterpret_cast<const char*>(ser->data()),
                  static_cast<std::streamsize>(ser->size()));
    }
    dc::RetypesArchive loaded;
    int code = 0;
    CHECK(loadRetypesFile(tmp.string(), loaded, code));
    CHECK(code == 0);
    CHECK(loaded.typedefs.count("my_uint") == 1);
    CHECK(loaded.tags.count("Point") == 1);
    CHECK(loaded.tags.count("Word") == 1);
    std::filesystem::remove(tmp);

    // Missing file -> clean failure, nonzero code.
    dc::RetypesArchive missing;
    CHECK(!loadRetypesFile("no/such/file.retypes", missing, code));
    CHECK(code != 0);

    // Garbage bytes -> parse error, nonzero code.
    {
        const auto bad = std::filesystem::temp_directory_path() /
                         "dc_retypes_cli_bad.bin";
        std::ofstream out(bad, std::ios::binary);
        out << "not a retypes file";
        out.close();
        CHECK(!loadRetypesFile(bad.string(), missing, code));
        CHECK(code != 0);
        std::filesystem::remove(bad);
    }

    if (failures == 0) {
        std::printf("retypes_cli_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "retypes_cli_tests: %d check(s) failed\n", failures);
    return 1;
}
