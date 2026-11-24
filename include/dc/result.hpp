#pragma once

#include <string>
#include <utility>

namespace dc {

// Minimal fallible-result type for public APIs that used to return
// std::optional<T> plus a std::string& error out-param (or bool + error).
//
//   Result<ElfFile> elf = ElfFile::load(path);
//   if (!elf) { std::cerr << elf.error; ... }
//   elf->sections();          // operator-> forwards to the payload
//   const ElfFile& f = *elf;   // operator* likewise
//
// `ok` mirrors std::optional's engaged state; `value` is only meaningful
// when ok is true (it is default-constructed otherwise, so T must be
// default-constructible — all current payloads are plain data structs).
// `error` carries the human-readable failure message on !ok and is empty
// on success.
//
// Pure lookups that report absence rather than failure (ElfFile::view,
// readU32, sectionBytes, ...) intentionally remain std::optional — an
// absent section is not an error.
template <typename T>
struct Result {
    bool ok = false;
    T value{};
    std::string error;

    static Result success(T v) {
        Result r;
        r.ok = true;
        r.value = std::move(v);
        return r;
    }
    static Result failure(std::string msg) {
        Result r;
        r.error = std::move(msg);
        return r;
    }

    explicit operator bool() const noexcept { return ok; }
    // std::optional-style spelling for has-a-value checks.
    bool has_value() const noexcept { return ok; }
    T& operator*() noexcept { return value; }
    const T& operator*() const noexcept { return value; }
    T* operator->() noexcept { return &value; }
    const T* operator->() const noexcept { return &value; }
};

// Void specialization for operations that only report success/failure
// (e.g. instruction decode into an out-param, saveProject).
template <>
struct Result<void> {
    bool ok = false;
    std::string error;

    static Result success() {
        Result r;
        r.ok = true;
        return r;
    }
    static Result failure(std::string msg) {
        Result r;
        r.error = std::move(msg);
        return r;
    }

    explicit operator bool() const noexcept { return ok; }
};

}  // namespace dc
