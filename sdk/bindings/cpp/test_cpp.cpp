#include <cassert>
#include <iostream>
#include <string_view>

#include "metatron.hpp"

static std::span<const uint8_t> as_bytes(std::string_view s) {
    return {reinterpret_cast<const uint8_t *>(s.data()), s.size()};
}

int main(int argc, char **argv) {
    if (argc < 2) {
        try {
            (void)metatron::Client::connect("127.0.0.1:1");
            return 1;
        } catch (const metatron::Error &e) {
            assert(std::string_view(e.what()).size() > 0);
            std::cout << "cpp-binding smoke ok (error: " << e.what() << ")\n";
            return 0;
        }
    }

    auto client = metatron::Client::connect(argv[1]);
    auto auth = client.auth(1, "root", "pw");
    assert(auth.ns_id == 1);
    client.ping();

    client.set(as_bytes("hello"), as_bytes("world"), 5000);
    auto got = client.get(as_bytes("hello"));
    assert(got.has_value());
    assert(std::string_view(reinterpret_cast<const char *>(got->data()), got->size()) == "world");
    assert(client.del(as_bytes("hello")));

    std::cout << "cpp-binding roundtrip ok\n";
    return 0;
}
