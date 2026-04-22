#include <openssl/sha.h>
#include "pes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// ─── PROVIDED ─────────────────────────────────────────

void hash_to_hex(const ObjectID *id, char *hex_out) {
    for (int i = 0; i < HASH_SIZE; i++) {
        sprintf(hex_out + i * 2, "%02x", id->hash[i]);
    }
    hex_out[HASH_HEX_SIZE] = '\0';
}

int hex_to_hash(const char *hex, ObjectID *id_out) {
    if (strlen(hex) < HASH_HEX_SIZE) return -1;
    for (int i = 0; i < HASH_SIZE; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
        id_out->hash[i] = (uint8_t)byte;
    }
    return 0;
}

void compute_hash(const void *data, size_t len, ObjectID *id_out) {
    ObjectID id;
    compute_hash(buffer, total_size, &id);
    memcpy(out_hash, id.hash, HASH_SIZE);
}

void object_path(const ObjectID *id, char *path_out, size_t path_size) {
    char hex[HASH_HEX_SIZE + 1];
    hash_to_hex(id, hex);
    snprintf(path_out, path_size, "%s/%.2s/%s", OBJECTS_DIR, hex, hex + 2);
}

int object_exists(const ObjectID *id) {
    char path[512];
    object_path(id, path, sizeof(path));
    return access(path, F_OK) == 0;
}

// ─── WRITE ───────────────────────────────────────────

int object_write(const char *type, const void *data, size_t size, unsigned char *out_hash) {
    char header[64];
    int header_len = snprintf(header, sizeof(header), "%s %zu", type, size) + 1;

    size_t total_size = header_len + size;
    unsigned char *buffer = malloc(total_size);
    if (!buffer) return -1;

    memcpy(buffer, header, header_len);
    memcpy(buffer + header_len, data, size);

    SHA256(buffer, total_size, out_hash);

    char hex[65];
    for (int i = 0; i < 32; i++) {
        sprintf(hex + i * 2, "%02x", out_hash[i]);
    }
    hex[64] = '\0';

    mkdir(".pes", 0755);
    mkdir(".pes/objects", 0755);

    char dir[256];
    snprintf(dir, sizeof(dir), ".pes/objects/%.2s", hex);
    mkdir(dir, 0755);

    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, hex + 2);

    if (access(path, F_OK) == 0) {
        free(buffer);
        return 0;
    }

    FILE *f = fopen(path, "wb");
    if (!f) {
        free(buffer);
        return -1;
    }

    fwrite(buffer, 1, total_size, f);
    fclose(f);

    free(buffer);
    return 0;
}

// ─── READ ───────────────────────────────────────────

int object_read(const ObjectID *id, ObjectType *type, void **data, size_t *size) {
    char path[512];
    object_path(id, path, sizeof(path));

    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    fseek(f, 0, SEEK_END);
    size_t file_size = ftell(f);
    rewind(f);

    unsigned char *buffer = malloc(file_size);
    if (!buffer) {
        fclose(f);
        return -1;
    }

    fread(buffer, 1, file_size, f);
    fclose(f);

    // verify hash
    ObjectID check;
    compute_hash(buffer, file_size, &check);

    if (memcmp(id->hash, check.hash, HASH_SIZE) != 0) {
        free(buffer);
        return -1;
    }

    // parse header
    char *null_pos = memchr(buffer, '\0', file_size);
    if (!null_pos) {
        free(buffer);
        return -1;
    }

    size_t header_len = null_pos - (char *)buffer;

    char header[64];
    memcpy(header, buffer, header_len);
    header[header_len] = '\0';

    char type_str[16];
    sscanf(header, "%s %zu", type_str, size);

    // map type
    if (strcmp(type_str, "blob") == 0) {
        *type = OBJ_BLOB;
    } else if (strcmp(type_str, "tree") == 0) {
        *type = OBJ_TREE;
    } else if (strcmp(type_str, "commit") == 0) {
        *type = OBJ_COMMIT;
    } else {
        free(buffer);
        return -1;
    }

    // extract data
    size_t data_offset = header_len + 1;

    *data = malloc(*size);
    if (!*data) {
        free(buffer);
        return -1;
    }

    memcpy(*data, buffer + data_offset, *size);

    free(buffer);
    return 0;
}