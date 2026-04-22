// object.c — Content-addressable object store
//
// PROVIDED functions: compute_hash, object_path, object_exists, hash_to_hex, hex_to_hash
// TODO functions:     object_write, object_read

#include "pes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/evp.h>

// ─── PROVIDED ────────────────────────────────────────────────────────────────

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
    unsigned int hash_len;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, id_out->hash, &hash_len);
    EVP_MD_CTX_free(ctx);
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

// ─── IMPLEMENTED ─────────────────────────────────────────────────────────────

int object_write(ObjectType type, const void *data, size_t len, ObjectID *id_out) {
    const char *type_str = (type == OBJ_BLOB)   ? "blob"   :
                           (type == OBJ_TREE)   ? "tree"   : "commit";
    char header[64];
    int hdr_len = snprintf(header, sizeof(header), "%s %zu", type_str, len);
    size_t full_len = (size_t)hdr_len + 1 + len;

    uint8_t *full = malloc(full_len);
    if (!full) return -1;
    memcpy(full, header, hdr_len + 1);
    memcpy(full + hdr_len + 1, data, len);

    ObjectID id;
    compute_hash(full, full_len, &id);
    if (id_out) *id_out = id;

    if (object_exists(&id)) {
        free(full);
        return 0;
    }

    char path[512];
    object_path(&id, path, sizeof(path));

    char dir[512];
    char hex[HASH_HEX_SIZE + 1];
    hash_to_hex(&id, hex);
    snprintf(dir, sizeof(dir), "%s/%.2s", OBJECTS_DIR, hex);
    mkdir(dir, 0755);

    char tmp[520];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);

    int fd = open(tmp, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) { free(full); return -1; }

    if (write(fd, full, full_len) != (ssize_t)full_len) {
        close(fd); free(full); return -1;
    }

    fsync(fd);
    close(fd);
    free(full);

    if (rename(tmp, path) != 0) return -1;

    int dfd = open(dir, O_RDONLY);
    if (dfd >= 0) { fsync(dfd); close(dfd); }

    return 0;
}

int object_read(const ObjectID *id, ObjectType *type_out, void **data_out, size_t *len_out) {
    char path[512];
    object_path(id, path, sizeof(path));

    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    fseek(f, 0, SEEK_END);
    long file_size = ftell(f);
    fseek(f, 0, SEEK_SET);

    uint8_t *buffer = malloc((size_t)file_size);
    if (!buffer) { fclose(f); return -1; }

    if ((long)fread(buffer, 1, (size_t)file_size, f) != file_size) {
        fclose(f); free(buffer); return -1;
    }
    fclose(f);

    ObjectID computed;
    compute_hash(buffer, (size_t)file_size, &computed);
    if (memcmp(computed.hash, id->hash, HASH_SIZE) != 0) {
        free(buffer); return -1;
    }

    uint8_t *null_pos = memchr(buffer, '\0', (size_t)file_size);
    if (!null_pos) { free(buffer); return -1; }

    char *hdr = (char *)buffer;
    if      (strncmp(hdr, "blob ",   5) == 0) *type_out = OBJ_BLOB;
    else if (strncmp(hdr, "tree ",   5) == 0) *type_out = OBJ_TREE;
    else if (strncmp(hdr, "commit ", 7) == 0) *type_out = OBJ_COMMIT;
    else { free(buffer); return -1; }

    size_t data_offset = (size_t)(null_pos - buffer) + 1;
    size_t data_len    = (size_t)file_size - data_offset;

    void *out = malloc(data_len + 1);
    if (!out) { free(buffer); return -1; }
    memcpy(out, buffer + data_offset, data_len);
    ((uint8_t *)out)[data_len] = 0;

    *data_out = out;
    *len_out  = data_len;

    free(buffer);
    return 0;
}