#pragma comment(lib, "ws2_32.lib")
#include <winsock2.h>
#include <windows.h>
#include <fmt/format.h>
#include <string>
#include <thread>
#include <mutex>
#include <list>
#include "DataBase.h"

#define PORT 8080

std::list<SOCKET> clients;
std::mutex clientsMutex;
std::mutex consoleMutex;

bool sendAll(SOCKET socket, const std::string& data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
        const int result = send(
            socket,
            data.data() + sent,
            static_cast<int>(data.size() - sent),
            0
        );
        if (result == SOCKET_ERROR || result == 0) {
            return false;
        }
        sent += static_cast<std::size_t>(result);
    }
    return true;
}

bool receiveLine(SOCKET socket, std::string& line) {
    line.clear();
    char symbol = '\0';

    while (line.size() <= 4096) {
        const int received = recv(socket, &symbol, 1, 0);
        if (received <= 0) {
            return false;
        }
        if (symbol == '\n') {
            return true;
        }
        if (symbol != '\r') {
            line.push_back(symbol);
        }
    }
    return false;
}

void HandleClient(const SOCKET clientSocket) {
    std::string userInfo;
    if (!receiveLine(clientSocket, userInfo)) {
        closesocket(clientSocket);
        return;
    }

    const std::size_t separator = userInfo.find(':');
    if (separator == std::string::npos || separator == 0) {
        sendAll(clientSocket, "AUTH_ERROR|Некорректные данные для входа\n");
        closesocket(clientSocket);
        return;
    }

    const std::string username = userInfo.substr(0, separator);
    const std::string password = userInfo.substr(separator + 1);
    std::string response;


    const bool authenticated = checkAuth(username, password, response);
    const std::string authResponse =
        (authenticated ? "AUTH_OK|" : "AUTH_FAIL|") + response;

    if (!sendAll(clientSocket, authResponse + "\n")) {
        closesocket(clientSocket);
        return;
    }
    if (!authenticated) {
        closesocket(clientSocket);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(clientsMutex);
        clients.push_back(clientSocket);
    }
    {
        std::lock_guard<std::mutex> lock(consoleMutex);
        fmt::print("Пользователь {} подключился\n", username);
    }

    char messageBuffer[1024];
    while (true) {
        const int bytesReceived = recv(clientSocket, messageBuffer, sizeof(messageBuffer) - 1, 0);
        if (bytesReceived <= 0) {
            break;
        }

        messageBuffer[bytesReceived] = '\0';
        const std::string message = fmt::format("[{}]: {}", username, messageBuffer);

        std::lock_guard<std::mutex> lock(clientsMutex);
        {
            std::lock_guard<std::mutex> consoleLock(consoleMutex);
            fmt::print("{}\n", message);
        }

        for (const SOCKET client : clients) {
            if (client != clientSocket) {
                sendAll(client, message);
            }
        }
    }

    {
        std::lock_guard<std::mutex> lock(clientsMutex);
        clients.remove(clientSocket);
    }
    {
        std::lock_guard<std::mutex> lock(consoleMutex);
        fmt::print("{} отключился\n", username);
    }
    closesocket(clientSocket);
}

int main() {
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);

    int result = open_db();
    if (result != SQLITE_OK) {
        fmt::print(stderr, "Не удалось открыть базу данных: {}\n", result);
        return 1;
    }

    result = create_table();
    if (result != SQLITE_OK) {
        fmt::print(stderr, "Не удалось создать таблицу: {}\n", result);
        close_db();
        return 1;
    }

    result = migrate_legacy_passwords();
    if (result != SQLITE_OK) {
        fmt::print(stderr, "Не удалось обновить старые пароли: {}\n", result);
        close_db();
        return 1;
    }

    WSADATA wsaData;
    result = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (result != 0) {
        fmt::print(stderr, "WSAStartup завершился с ошибкой: {}\n", result);
        close_db();
        return 1;
    }

    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        fmt::print(stderr, "socket() завершился с ошибкой: {}\n", WSAGetLastError());
        WSACleanup();
        close_db();
        return 1;
    }

    sockaddr_in serverInfo{};
    serverInfo.sin_family = AF_INET;
    serverInfo.sin_port = htons(PORT);
    serverInfo.sin_addr.s_addr = INADDR_ANY;

    result = bind(listener, reinterpret_cast<sockaddr*>(&serverInfo), sizeof(serverInfo));
    if (result == SOCKET_ERROR) {
        fmt::print(stderr, "bind() завершился с ошибкой: {}\n", WSAGetLastError());
        closesocket(listener);
        WSACleanup();
        close_db();
        return 1;
    }

    result = listen(listener, SOMAXCONN);
    if (result == SOCKET_ERROR) {
        fmt::print(stderr, "listen() завершился с ошибкой: {}\n", WSAGetLastError());
        closesocket(listener);
        WSACleanup();
        close_db();
        return 1;
    }

    fmt::print("Сервер запущен. Порт: {}\n", PORT);

    while (true) {
        const SOCKET clientSocket = accept(listener, nullptr, nullptr);
        if (clientSocket == INVALID_SOCKET) {
            fmt::print(stderr, "accept() завершился с ошибкой: {}\n", WSAGetLastError());
            break;
        }

        std::thread clientThread(HandleClient, clientSocket);
        clientThread.detach();
    }

    closesocket(listener);
    WSACleanup();
    close_db();
    return 0;
}
