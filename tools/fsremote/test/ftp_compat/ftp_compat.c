#define _POSIX_C_SOURCE 200809L
#include "switch.h"
#include <sys/stat.h>

Result fsFsOpenDirectory(FsFileSystem *fs, const char *path, u32 mode, FsDir *out) {
    (void)mode;
    memset(out, 0, sizeof *out);
    int n = snprintf(out->root, sizeof out->root, "%s%s", fs->root, path);
    if (n <= 0 || n >= (int)sizeof out->root) return 1;
    out->dir = opendir(out->root);
    return out->dir ? 0 : 1;
}

Result fsDirRead(FsDir *dir, s64 *count, size_t max, FsDirectoryEntry *out) {
    (void)max;
    *count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir->dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char path[1500];
        int n = snprintf(path, sizeof path, "%s/%s", dir->root, entry->d_name);
        if (n <= 0 || n >= (int)sizeof path) return 1;
        struct stat st;
        if (lstat(path, &st) != 0 || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))) continue;
        if (strlen(entry->d_name) >= sizeof out->name) return 1;
        snprintf(out->name, sizeof out->name, "%s", entry->d_name);
        out->type = S_ISDIR(st.st_mode) ? FsDirEntryType_Dir : FsDirEntryType_File;
        out->file_size = st.st_size;
        *count = 1;
        return 0;
    }
    return 0;
}

void fsDirClose(FsDir *dir) {
    if (dir->dir) closedir(dir->dir);
    dir->dir = NULL;
}
