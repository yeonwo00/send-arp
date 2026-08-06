#include "mac.h"

#include <cstdio>
#include <stdexcept>

Mac::Mac(const std::string& value) {
    unsigned int bytes[Size];

    int count = std::sscanf(
        value.c_str(),
        "%x:%x:%x:%x:%x:%x",
        &bytes[0], &bytes[1], &bytes[2],
        &bytes[3], &bytes[4], &bytes[5]
    );

    if (count != Size) {
        throw std::invalid_argument("invalid MAC address: " + value);
    }

    for (int i = 0; i < Size; ++i) {
        if (bytes[i] > 0xFF) {
            throw std::invalid_argument("invalid MAC address: " + value);
        }

        mac_[i] = static_cast<uint8_t>(bytes[i]);
    }
}

Mac::operator std::string() const {
    char buffer[18];

    std::snprintf(
        buffer,
        sizeof(buffer),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        mac_[0], mac_[1], mac_[2],
        mac_[3], mac_[4], mac_[5]
    );

    return std::string(buffer);
}