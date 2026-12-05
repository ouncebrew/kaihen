#pragma once
#include "shim.h"
#include <dirent.h>

#define FsDirOpenMode_ReadDirs 1
#define FsDirOpenMode_ReadFiles 2
#define FsReadOption_None 0

typedef struct {
    DIR *dir;
    char root[1024];
} FsDir;

typedef struct {
    char name[FS_MAX_PATH];
    int type;
    s64 file_size;
} FsDirectoryEntry;

Result fsFsOpenDirectory(FsFileSystem *fs, const char *path, u32 mode, FsDir *out);
Result fsDirRead(FsDir *dir, s64 *count, size_t max, FsDirectoryEntry *out);
void fsDirClose(FsDir *dir);
