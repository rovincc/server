#include "DataBase.h"
#include "PasswordHash.h"

#include <fmt/format.h>

#include <vector>
#include <utility>

sqlite3* db = nullptr;

int open_db() {
    const int result = sqlite3_open("example.db", &db);
    if (result == SQLITE_OK) {
        sqlite3_busy_timeout(db, 5000);
    }
    return result;
}

void close_db() {
    if (db != nullptr) {
        sqlite3_close(db);
        db = nullptr;
    }
}

int create_table() {
    const char* table =
        "CREATE TABLE IF NOT EXISTS USERS("
        "ID INTEGER PRIMARY KEY AUTOINCREMENT, "
        "LOGIN TEXT NOT NULL UNIQUE, "
        "PASSWORD TEXT NOT NULL);";

    char* errorMessage = nullptr;
    const int result = sqlite3_exec(db, table, nullptr, nullptr, &errorMessage);
    if (result != SQLITE_OK) {
        fmt::print(stderr, "Error creating table: {}\n", errorMessage ? errorMessage : sqlite3_errmsg(db));
        sqlite3_free(errorMessage);
    }
    return result;
}

int migrate_legacy_passwords() {
    const char* selectSql = "SELECT ID, PASSWORD FROM USERS";
    sqlite3_stmt* selectStmt = nullptr;
    int result = sqlite3_prepare_v2(db, selectSql, -1, &selectStmt, nullptr);
    if (result != SQLITE_OK) {
        return result;
    }

    std::vector<std::pair<int, std::string>> legacyPasswords;
    while ((result = sqlite3_step(selectStmt)) == SQLITE_ROW) {
        const int id = sqlite3_column_int(selectStmt, 0);
        const auto* passwordText = sqlite3_column_text(selectStmt, 1);
        const std::string password = passwordText
            ? reinterpret_cast<const char*>(passwordText)
            : "";

        if (!isPasswordHash(password)) {
            legacyPasswords.emplace_back(id, password);
        }
    }
    sqlite3_finalize(selectStmt);

    if (result != SQLITE_DONE) {
        return result;
    }

    const char* updateSql = "UPDATE USERS SET PASSWORD = ? WHERE ID = ?";
    sqlite3_stmt* updateStmt = nullptr;
    result = sqlite3_prepare_v2(db, updateSql, -1, &updateStmt, nullptr);
    if (result != SQLITE_OK) {
        return result;
    }

    for (const auto& [id, oldPassword] : legacyPasswords) {
        std::string newHash;
        if (!hashPassword(oldPassword, newHash)) {
            sqlite3_finalize(updateStmt);
            fmt::print(stderr, "Не удалось создать хэш для старого пароля пользователя с ID {}\n", id);
            return SQLITE_ERROR;
        }

        sqlite3_reset(updateStmt);
        sqlite3_clear_bindings(updateStmt);
        sqlite3_bind_text(updateStmt, 1, newHash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(updateStmt, 2, id);

        result = sqlite3_step(updateStmt);
        if (result != SQLITE_DONE) {
            sqlite3_finalize(updateStmt);
            return result;
        }
    }

    sqlite3_finalize(updateStmt);
    if (!legacyPasswords.empty()) {
        fmt::print("Переведено старых паролей на безопасное хранение: {}\n", legacyPasswords.size());
    }
    return SQLITE_OK;
}

bool checkAuth(const std::string& login, const std::string& password, std::string& response) {
    const char* selectSql = "SELECT PASSWORD FROM USERS WHERE LOGIN = ?";
    sqlite3_stmt* selectStmt = nullptr;

    int result = sqlite3_prepare_v2(db, selectSql, -1, &selectStmt, nullptr);
    if (result != SQLITE_OK) {
        response = "Ошибка обращения к базе данных";
        return false;
    }

    result = sqlite3_bind_text(selectStmt, 1, login.c_str(), -1, SQLITE_TRANSIENT);
    if (result != SQLITE_OK) {
        sqlite3_finalize(selectStmt);
        response = "Не удалось проверить логин";
        return false;
    }

    result = sqlite3_step(selectStmt);
    if (result == SQLITE_ROW) {
        const auto* passwordText = sqlite3_column_text(selectStmt, 0);
        const std::string storedPassword = passwordText
            ? reinterpret_cast<const char*>(passwordText)
            : "";
        sqlite3_finalize(selectStmt);

        if (verifyPassword(password, storedPassword)) {
            response = "Вход выполнен";
            return true;
        }

        response = "Неверный пароль. Повторите вход";
        return false;
    }

    sqlite3_finalize(selectStmt);
    if (result != SQLITE_DONE) {
        response = "Ошибка чтения пользователя из базы данных";
        return false;
    }
    std::string passwordHash;
    if (!hashPassword(password, passwordHash)) {
        response = "Не удалось захэшировать пароль";
        return false;
    }

    const char* insertSql = "INSERT INTO USERS (LOGIN, PASSWORD) VALUES (?, ?)";
    sqlite3_stmt* insertStmt = nullptr;
    result = sqlite3_prepare_v2(db, insertSql, -1, &insertStmt, nullptr);
    if (result != SQLITE_OK) {
        response = "Не удалось создать пользователя";
        return false;
    }

    sqlite3_bind_text(insertStmt, 1, login.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insertStmt, 2, passwordHash.c_str(), -1, SQLITE_TRANSIENT);
    result = sqlite3_step(insertStmt);
    sqlite3_finalize(insertStmt);

    if (result == SQLITE_DONE) {
        response = "Вы зарегистрированы и вошли в систему";
        return true;
    }

    response = "Не удалось зарегистрировать пользователя";
    return false;
}
