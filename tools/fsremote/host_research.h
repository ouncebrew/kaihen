#pragma once
#include "research.h"
#include <stdio.h>

typedef struct {
    char fixture[1024];
    char bcat_fixture[1024];
    FILE *file;
    int pseudo;
    unsigned char info[0x1a4];
    unsigned char save_info[0x60];
} HostResearch;

void host_research_init(HostResearch *b, const char *fixture, const char *bcat_fixture);
extern const ResearchOps host_research_ops;
