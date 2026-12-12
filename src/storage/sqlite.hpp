#pragma once
#include <sqlite3.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace lanlink::storage::sqlite_detail {
[[noreturn]] void throw_sqlite(sqlite3* database, std::string_view operation, int status);
void execute(sqlite3* database, const char* sql);
class Statement {
  public:
    Statement(sqlite3* database, const char* sql);

    ~Statement();

    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    void bind_blob(const int index, const void* data, const std::size_t size);

    void bind_text(const int index, const std::string_view value);

    void bind_integer(const int index, const std::int64_t value);

    [[nodiscard]] bool step_row();

    void step_done();

    template <std::size_t Size>
    [[nodiscard]] std::array<std::byte, Size> column_blob(const int column) const {
        if (sqlite3_column_type(statement_, column) != SQLITE_BLOB ||
            sqlite3_column_bytes(statement_, column) != static_cast<int>(Size)) {
            throw std::runtime_error("SQLite row contains an invalid identifier");
        }

        const auto* data = static_cast<const std::byte*>(sqlite3_column_blob(statement_, column));

        if (data == nullptr) {
            throw std::runtime_error("SQLite row contains a null identifier");
        }

        std::array<std::byte, Size> result{};
        std::copy_n(data, Size, result.begin());
        return result;
    }

    [[nodiscard]] std::vector<std::byte> column_bytes(const int column) const;

    [[nodiscard]] std::string column_text(const int column) const;

    [[nodiscard]] std::int64_t column_integer(const int column) const;

  private:
    sqlite3* database_ = nullptr;
    sqlite3_stmt* statement_ = nullptr;
};

class Transaction {
  public:
    Transaction(sqlite3* database, const bool write);

    ~Transaction();

    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;

    void commit();

  private:
    sqlite3* database_ = nullptr;
    bool active_ = true;
};

std::int64_t query_integer(sqlite3* database, const char* sql);
std::string query_text(sqlite3* database, const char* sql);
} // namespace lanlink::storage::sqlite_detail
