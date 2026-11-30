#pragma once

#include <string>

// Создаёт строку вида: pbkdf2_sha256$600000$<salt>$<hash>.
[[nodiscard]] bool hashPassword(const std::string& password, std::string& result);

// Проверяет пароль по сохранённой соли и хэшу.
[[nodiscard]] bool verifyPassword(const std::string& password, const std::string& storedHash);

// Проверяет, что значение уже хранится в новом формате.
[[nodiscard]] bool isPasswordHash(const std::string& value);
