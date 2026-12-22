#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "metatron.h"

int main(int argc, char **argv) {
    if (argc < 2) {
        MetatronHandle *bad = mtr_connect("127.0.0.1:1");
        assert(bad == NULL);
        const char *err = mtr_last_error(NULL);
        assert(err != NULL && strlen(err) > 0);
        printf("c-binding smoke ok (connect error captured: %s)\n", err);
        return 0;
    }

    const char *addr = argv[1];
    MetatronHandle *h = mtr_connect(addr);
    if (!h) {
        fprintf(stderr, "connect failed: %s\n", mtr_last_error(NULL));
        return 1;
    }

    uint32_t ns_id = 0, perms = 0;
    if (mtr_auth(h, 1, "root", "pw", &ns_id, &perms) != MTR_OK) {
        fprintf(stderr, "auth failed: %s\n", mtr_last_error(h));
        mtr_close(h);
        return 1;
    }
    assert(ns_id == 1);
    assert(mtr_ping(h) == MTR_OK);

    const uint8_t key[] = "hello";
    const uint8_t val[] = "world";
    assert(mtr_set(h, key, sizeof(key) - 1, val, sizeof(val) - 1, 5000, 0) == MTR_OK);

    uint8_t found = 0;
    MtrBytes got = {0};
    assert(mtr_get(h, key, sizeof(key) - 1, &found, &got) == MTR_OK);
    assert(found == 1);
    assert(got.len == sizeof(val) - 1 && memcmp(got.ptr, val, got.len) == 0);
    mtr_free_bytes(got);

    uint8_t deleted = 0;
    assert(mtr_del(h, key, sizeof(key) - 1, &deleted) == MTR_OK);
    assert(deleted == 1);

    mtr_close(h);
    printf("c-binding roundtrip ok\n");
    return 0;
}
