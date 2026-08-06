#include "ip.h"

#include <arpa/inet.h>
#include <stdexcept>

Ip::Ip(const std::string value) {
    if (inet_pton(AF_INET, value.c_str(), &ip_) != 1) {
        throw std::invalid_argument("invalid IPv4 address: " + value);
    }
}

Ip::operator std::string() const {
    char buffer[INET_ADDRSTRLEN];

    if (inet_ntop(AF_INET, &ip_, buffer, sizeof(buffer)) == nullptr) {
        return {};
    }

    return std::string(buffer);
}