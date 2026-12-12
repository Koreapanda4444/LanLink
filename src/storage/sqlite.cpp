#include "sqlite.hpp"
#include <limits>

namespace lanlink::storage::sqlite_detail {
[[noreturn]] void throw_sqlite(sqlite3* database, const std::string_view operation, const int status) {
    const char* detail = database == nullptr ? nullptr : sqlite3_errmsg(database);
    std::string message(operation);
    message += " failed (" + std::to_string(status) + ")";

    if (detail != nullptr) {
        message += ": ";
        message += detail;
    }

    throw std::runtime_error(message);
}

void execute(sqlite3* database, const char* sql) {
    char* detail = nullptr;
    const int status = sqlite3_exec(database, sql, nullptr, nullptr, &detail);

    if (status == SQLITE_OK) {
        return;
    }

    std::string message = "SQLite statement failed (" + std::to_string(status) + ")";

    if (detail != nullptr) {
        message += ": ";
        message += detail;
        sqlite3_free(detail);
    }

    throw std::runtime_error(message);
}

Transaction::Transaction(sqlite3* database, const bool write) : database_(database) {
    execute(database_, write ? "BEGIN IMMEDIATE;" : "BEGIN;");
}

Transaction::~Transaction() {
    if (active_) {
        sqlite3_exec(database_, "ROLLBACK;", nullptr, nullptr, nullptr);
    }
}

void Transaction::commit() {
    execute(database_, "COMMIT;");
    active_ = false;
}

Statement::Statement(sqlite3* database, const char* sql) : database_(database) {
    const int status = sqlite3_prepare_v2(database_, sql, -1, &statement_, nullptr);

    if (status != SQLITE_OK) {
        throw_sqlite(database_, "preparing SQLite statement", status);
    }
}

Statement::~Statement() {
    sqlite3_finalize(statement_);
}

void Statement::bind_blob(const int index, const void* data, const std::size_t size) {
    if (size > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("SQLite blob is too large");
    }

    const int status = sqlite3_bind_blob(statement_, index, data, static_cast<int>(size), SQLITE_TRANSIENT);

    if (status != SQLITE_OK) {
        throw_sqlite(database_, "binding SQLite blob", status);
    }
}

void Statement::bind_text(const int index, const std::string_view value) {
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("SQLite text is too large");
    }

    const int status =
        sqlite3_bind_text(statement_, index, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT);

    if (status != SQLITE_OK) {
        throw_sqlite(database_, "binding SQLite text", status);
    }
}

void Statement::bind_integer(const int index, const std::int64_t value) {
    const int status = sqlite3_bind_int64(statement_, index, value);

    if (status != SQLITE_OK) {
        throw_sqlite(database_, "binding SQLite integer", status);
    }
}

[[nodiscard]] bool Statement::step_row() {
    const int status = sqlite3_step(statement_);

    if (status == SQLITE_ROW) {
        return true;
    }
    if (status == SQLITE_DONE) {
        return false;
    }

    throw_sqlite(database_, "reading SQLite row", status);
}

void Statement::step_done() {
    const int status = sqlite3_step(statement_);

    if (status != SQLITE_DONE) {
        throw_sqlite(database_, "executing SQLite statement", status);
    }
}

[[nodiscard]] std::vector<std::byte> Statement::column_bytes(const int column) const {
    const auto size = sqlite3_column_bytes(statement_, column);
    const auto* data = static_cast<const std::byte*>(sqlite3_column_blob(statement_, column));
    if (!data || size <= 0 || size > 32768)
        throw std::runtime_error("invalid policy document");
    return {data, data + size};
}

[[nodiscard]] std::string Statement::column_text(const int column) const {
    if (sqlite3_column_type(statement_, column) != SQLITE_TEXT) {
        throw std::runtime_error("SQLite row contains invalid text");
    }

    const auto* data = sqlite3_column_text(statement_, column);
    const int size = sqlite3_column_bytes(statement_, column);

    if (data == nullptr || size < 0) {
        throw std::runtime_error("SQLite row contains null text");
    }

    return {reinterpret_cast<const char*>(data), static_cast<std::size_t>(size)};
}

[[nodiscard]] std::int64_t Statement::column_integer(const int column) const {
    if (sqlite3_column_type(statement_, column) != SQLITE_INTEGER) {
        throw std::runtime_error("SQLite row contains an invalid integer");
    }

    return sqlite3_column_int64(statement_, column);
}

std::int64_t query_integer(sqlite3* database, const char* sql) {
    Statement statement(database, sql);

    if (!statement.step_row()) {
        throw std::runtime_error("SQLite query returned no rows");
    }

    const auto result = statement.column_integer(0);

    if (statement.step_row()) {
        throw std::runtime_error("SQLite query returned multiple rows");
    }

    return result;
}

std::string query_text(sqlite3* database, const char* sql) {
    Statement statement(database, sql);

    if (!statement.step_row()) {
        throw std::runtime_error("SQLite query returned no rows");
    }

    auto result = statement.column_text(0);

    if (statement.step_row()) {
        throw std::runtime_error("SQLite query returned multiple rows");
    }

    return result;
}

} // namespace lanlink::storage::sqlite_detail
