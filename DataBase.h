#pragma once

#include "sqlite3.h"
#include <string>

[[nodiscard]] int open_db();
void close_db();
[[nodiscard]] int create_table();
[[nodiscard]] int migrate_legacy_passwords();
[[nodiscard]] bool checkAuth(const std::string& login, const std::string& password, std::string& response);
