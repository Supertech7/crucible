// Static archive (.a / .lib) parser tests: synthetic in-code archives
// covering normal members, "//" long names, BSD "#1/" names, symbol
// tables, thin archives, and malformed inputs. Self-contained block —
// built as its own executable (dc_archive_tests).

#include "dc/archive.hpp"
#include "dc/image.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,          \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

void writeFile(const char* path, const std::vector<uint8_t>& bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
}

// Pads/truncates `name` into the fixed 16-byte name field (space-padded).
std::string nameField(const std::string& name) {
    std::string f = name.substr(0, 16);
    f.append(16 - f.size(), ' ');
    return f;
}

// Appends one member (60-byte header + data + even pad) to `out`.
// `field` must already be exactly 16 bytes (use nameField() or a
// hand-built "#1/<len>" / "/<off>" field).
void addMember(std::vector<uint8_t>& out, const std::string& field,
               const std::vector<uint8_t>& data) {
    out.insert(out.end(), field.begin(), field.end());
    // date[12] uid[6] gid[6] mode[8] — contents ignored by the parser.
    out.insert(out.end(), 32, '0');
    std::string sz = std::to_string(data.size());
    sz.insert(0, 10 - sz.size(), ' ');
    out.insert(out.end(), sz.begin(), sz.end());
    out.push_back('`');
    out.push_back('\n');
    out.insert(out.end(), data.begin(), data.end());
    if (data.size() & 1) out.push_back(0);  // even alignment pad
}

std::vector<uint8_t> arHeader() {
    return {'!', '<', 'a', 'r', 'c', 'h', '>', '\n'};
}

// ---- normal archive: symbol table + two plain members ----
void testNormalArchive() {
    std::vector<uint8_t> bytes = arHeader();
    addMember(bytes, nameField("/"), {1, 2, 3, 4});          // symbol table
    const std::vector<uint8_t> text = {0x13, 0x05, 0x15, 0x00,
                                       0xef, 0x00, 0x00, 0x00};
    addMember(bytes, nameField("foo.o"), text);
    const std::vector<uint8_t> odd = {0xaa, 0xbb, 0xcc};     // odd size -> pad
    addMember(bytes, nameField("bar.o"), odd);
    writeFile("dc_test_archive.a", bytes);

    auto res = dc::ArchiveFile::load("dc_test_archive.a");
    CHECK(res.has_value());
    if (!res) {
        std::fprintf(stderr, "load failed: %s\n", res.error.c_str());
        std::remove("dc_test_archive.a");
        return;
    }
    const dc::ArchiveFile& arc = *res;
    CHECK(!arc.isThin());
    CHECK(arc.path() == "dc_test_archive.a");
    CHECK(arc.memberCount() == 3);
    CHECK(arc.members()[0].name == "/");
    CHECK(arc.members()[0].symbolTable);
    CHECK(arc.members()[1].name == "foo.o");
    CHECK(!arc.members()[1].symbolTable);
    CHECK(arc.members()[1].size == text.size());
    CHECK(arc.members()[2].name == "bar.o");
    CHECK(arc.members()[2].size == odd.size());

    // Round-trip member bytes by index and by name.
    auto b0 = arc.memberBytes(0);
    CHECK(b0.has_value());
    CHECK(b0->size() == 4 && (*b0)[0] == 1 && (*b0)[3] == 4);
    auto b1 = arc.memberBytes("foo.o");
    CHECK(b1.has_value());
    CHECK(*b1 == text);
    auto b2 = arc.memberBytes(2);
    CHECK(b2.has_value());
    CHECK(*b2 == odd);
    CHECK(!arc.memberBytes("missing.o").has_value());
    CHECK(!arc.memberBytes(arc.memberCount()).has_value());

    // BinaryImage::load must recognize the magic and fail cleanly.
    auto img = dc::BinaryImage::load("dc_test_archive.a");
    CHECK(!img.has_value());
    if (!img) {
        CHECK(img.error.find("ArchiveFile") != std::string::npos);
    }
    std::remove("dc_test_archive.a");
}

// ---- "//" long-name table + "/<offset>" references ----
void testLongNames() {
    const std::string longName = "a_ridiculously_long_member_name.o/\n";
    const std::string longName2 = "second_long_name_object_file.o/\n";
    std::string table = longName + longName2;
    std::vector<uint8_t> tbytes(table.begin(), table.end());

    std::vector<uint8_t> bytes = arHeader();
    addMember(bytes, nameField("//"), tbytes);            // name table
    addMember(bytes, nameField("/0"), {0x11, 0x22});       // -> longName
    // offset of second name = longName.size()
    std::string ref = "/" + std::to_string(longName.size());
    addMember(bytes, nameField(ref), {0x33});

    // In-memory parse also works.
    auto res = dc::ArchiveFile::parse(bytes, "mem.a");
    CHECK(res.has_value());
    if (!res) return;
    const auto& ms = res->members();
    CHECK(ms.size() == 3);
    CHECK(ms[0].name == "//");
    CHECK(ms[0].nameTable);
    CHECK(ms[1].name == "a_ridiculously_long_member_name.o");
    CHECK(ms[2].name == "second_long_name_object_file.o");
    auto b1 = res->memberBytes(1);
    CHECK(b1.has_value() && *b1 == std::vector<uint8_t>({0x11, 0x22}));

    // Unresolvable reference (no "//" member) stays literal.
    std::vector<uint8_t> lone = arHeader();
    addMember(lone, nameField("/42"), {0x01});
    auto loneRes = dc::ArchiveFile::parse(lone);
    CHECK(loneRes.has_value());
    CHECK(loneRes->members()[0].name == "/42");
}

// ---- BSD "#1/<len>" extended names ----
void testBsdNames() {
    const std::string embedded = "bsd_extended_name_member.o";  // 27 bytes
    const std::vector<uint8_t> payload = {9, 8, 7, 6, 5};

    // Field "#1/27" padded to 16 bytes; data = name bytes + payload,
    // header size covers both.
    std::string field = "#1/" + std::to_string(embedded.size());
    field.append(16 - field.size(), ' ');
    std::vector<uint8_t> data(embedded.begin(), embedded.end());
    data.insert(data.end(), payload.begin(), payload.end());

    std::vector<uint8_t> bytes = arHeader();
    addMember(bytes, field, data);

    auto res = dc::ArchiveFile::parse(bytes);
    CHECK(res.has_value());
    if (!res) return;
    CHECK(res->memberCount() == 1);
    CHECK(res->members()[0].name == embedded);
    CHECK(res->members()[0].size == payload.size());
    auto b = res->memberBytes(0);
    CHECK(b.has_value() && *b == payload);
}

// ---- thin archive: members are path references ----
void testThinArchive() {
    const std::vector<uint8_t> objBytes = {0xde, 0xad, 0xbe, 0xef, 0x01};
    writeFile("dc_thin_obj.bin", objBytes);

    std::vector<uint8_t> bytes = {'!', '<', 't', 'h', 'i', 'n', '>', '\n'};
    // Thin members are header-only: the size field records the
    // referenced file's size but no data/padding is stored.
    {
        std::string field = nameField("dc_thin_obj.bin");
        bytes.insert(bytes.end(), field.begin(), field.end());
        bytes.insert(bytes.end(), 32, '0');
        std::string sz = std::to_string(objBytes.size());
        sz.insert(0, 10 - sz.size(), ' ');
        bytes.insert(bytes.end(), sz.begin(), sz.end());
        bytes.push_back('`');
        bytes.push_back('\n');
        // no data, no pad
    }
    writeFile("dc_test_thin.a", bytes);

    auto res = dc::ArchiveFile::load("dc_test_thin.a");
    CHECK(res.has_value());
    if (!res) {
        std::fprintf(stderr, "thin load failed: %s\n", res.error.c_str());
        std::remove("dc_test_thin.a");
        std::remove("dc_thin_obj.bin");
        return;
    }
    CHECK(res->isThin());
    CHECK(res->memberCount() == 1);
    CHECK(res->members()[0].thin);
    CHECK(res->members()[0].name == "dc_thin_obj.bin");

    auto path = res->memberPath(res->members()[0]);
    CHECK(path.has_value());
    if (path) {
        CHECK(path->find("dc_thin_obj.bin") != std::string::npos);
    }
    auto b = res->memberBytes(0);
    CHECK(b.has_value());
    if (b) CHECK(*b == objBytes);

    // memberPath on an embedded member must fail.
    std::vector<uint8_t> normal = arHeader();
    addMember(normal, nameField("x.o"), {1});
    auto nres = dc::ArchiveFile::parse(normal);
    CHECK(nres.has_value());
    if (nres) {
        CHECK(!nres->memberPath(nres->members()[0]).has_value());
    }
    std::remove("dc_test_thin.a");
    std::remove("dc_thin_obj.bin");
}

// ---- malformed inputs ----
void testMalformed() {
    // Appends a header with caller-controlled size/fmag fields.
    const auto addBadHeader = [](std::vector<uint8_t>& b,
                                 const std::string& field,
                                 const std::string& size10,
                                 char f0, char f1,
                                 const std::vector<uint8_t>& data) {
        b.insert(b.end(), field.begin(), field.end());
        b.insert(b.end(), 32, '0');
        b.insert(b.end(), size10.begin(), size10.end());
        b.push_back(f0);
        b.push_back(f1);
        b.insert(b.end(), data.begin(), data.end());
    };
    const std::string fld = nameField("x.o");

    // Too small.
    {
        std::vector<uint8_t> b = {'!', '<'};
        CHECK(!dc::ArchiveFile::parse(b).has_value());
    }
    // Bad magic.
    {
        std::vector<uint8_t> b(64, 'X');
        CHECK(!dc::ArchiveFile::parse(b).has_value());
    }
    // Truncated header: magic + partial header.
    {
        std::vector<uint8_t> b = arHeader();
        b.insert(b.end(), 30, ' ');
        CHECK(!dc::ArchiveFile::parse(b).has_value());
    }
    // Bad fmag.
    {
        std::vector<uint8_t> b = arHeader();
        addBadHeader(b, fld, "         4", 'X', 'X', {1, 2, 3, 4});
        CHECK(!dc::ArchiveFile::parse(b).has_value());
    }
    // Non-decimal size field.
    {
        std::vector<uint8_t> b = arHeader();
        addBadHeader(b, fld, "   abcdefg", '`', '\n', {1, 2, 3, 4});
        CHECK(!dc::ArchiveFile::parse(b).has_value());
    }
    // Size field overrun: declares more bytes than remain.
    {
        std::vector<uint8_t> b = arHeader();
        addBadHeader(b, fld, "     99999", '`', '\n', {1, 2});
        CHECK(!dc::ArchiveFile::parse(b).has_value());
    }
    // Trailing garbage shorter than a header.
    {
        std::vector<uint8_t> b = arHeader();
        addMember(b, nameField("x.o"), {1, 2});
        b.insert(b.end(), 10, ' ');
        CHECK(!dc::ArchiveFile::parse(b).has_value());
    }
    // Empty archive (magic only) is valid.
    {
        auto b = arHeader();
        auto res = dc::ArchiveFile::parse(b);
        CHECK(res.has_value());
        CHECK(res->memberCount() == 0);
    }
    // memberBytes out-of-range offset cannot occur via parse (bounds are
    // enforced), but a hand-corrupted ArchiveMemberInfo still fails.
    {
        auto res = dc::ArchiveFile::parse(arHeader());
        CHECK(res.has_value());
        dc::ArchiveMemberInfo bad;
        bad.offset = ~uint64_t{0};
        bad.size = 1;
        CHECK(!res->memberBytes(bad).has_value());
    }
}

}  // namespace

int main() {
    testNormalArchive();
    testLongNames();
    testBsdNames();
    testThinArchive();
    testMalformed();
    if (failures == 0) {
        std::printf("dc_archive_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "dc_archive_tests: %d check(s) failed\n", failures);
    return 1;
}
