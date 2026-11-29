/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The host test of launch.c (tools/test_desk_port.py). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "launch.h"

static unsigned checks;

#define EXPECT(cond)                                                              \
    do {                                                                          \
        checks++;                                                                 \
        if (!(cond)) {                                                            \
            printf("launch_test: check failed at line %d: %s\n", __LINE__, #cond); \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

int main(void)
{
    desk_spawn s;
    /* A full line: the id, the path and 6 arguments. */
    EXPECT(desk_spawn_parse(&s, "alpha,/bin/c,a,60,80,200,120,C04040") == 0);
    EXPECT(strcmp(s.app_id, "alpha") == 0 && strcmp(s.path, "/bin/c") == 0);
    EXPECT(strcmp(s.argv[0], "/bin/c") == 0 && strcmp(s.argv[1], "a") == 0);
    EXPECT(strcmp(s.argv[6], "C04040") == 0 && s.argv[7] == NULL);
    /* The path alone. */
    EXPECT(desk_spawn_parse(&s, "x,/bin/c") == 0 && s.argv[1] == NULL);
    /* The most arguments: 8 after the path; the null is the tenth slot. */
    EXPECT(desk_spawn_parse(&s, "x,/p,1,2,3,4,5,6,7,8") == 0);
    EXPECT(strcmp(s.argv[8], "8") == 0 && s.argv[9] == NULL);
    /* One more is refused, whatever follows (this wrote past argv once). */
    EXPECT(desk_spawn_parse(&s, "x,/p,1,2,3,4,5,6,7,8,9") == -1);
    EXPECT(desk_spawn_parse(&s, "x,/p,1,2,3,4,5,6,7,8,9,10,11,12") == -1);
    /* No path, an empty path, a text with no comma. */
    EXPECT(desk_spawn_parse(&s, "x") == -1);
    EXPECT(desk_spawn_parse(&s, "x,") == -1);
    EXPECT(desk_spawn_parse(&s, "") == -1);
    /* An id of 64 bytes fits, of 65 is refused whole. */
    char id64[65], id65[66], text[512];
    memset(id64, 'a', 64);
    id64[64] = 0;
    memset(id65, 'a', 65);
    id65[65] = 0;
    snprintf(text, sizeof text, "%s,/p", id64);
    EXPECT(desk_spawn_parse(&s, text) == 0 && strcmp(s.app_id, id64) == 0);
    snprintf(text, sizeof text, "%s,/p", id65);
    EXPECT(desk_spawn_parse(&s, text) == -1);
    /* A path of 127 bytes fits, of 128 is refused. */
    char path[200];
    memset(path, 'p', 127);
    path[127] = 0;
    snprintf(text, sizeof text, "x,%s", path);
    EXPECT(desk_spawn_parse(&s, text) == 0 && strcmp(s.path, path) == 0);
    path[127] = 'p';
    path[128] = 0;
    snprintf(text, sizeof text, "x,%s", path);
    EXPECT(desk_spawn_parse(&s, text) == -1);
    /* A whole text of 255 bytes fits, of 256 is refused. */
    memset(text, 'a', 400);
    memcpy(text, "x,/p,", 5);
    text[255] = 0;
    EXPECT(desk_spawn_parse(&s, text) == 0);
    text[255] = 'a';
    text[256] = 0;
    EXPECT(desk_spawn_parse(&s, text) == -1);
    /* The launch list. */
    desk_spawn list[4];
    unsigned bad = 99;
    const char *conf =
        "# the launch list\n"
        "\n"
        "delta /bin/desk-client delta 340 40 160 100 40A0A0  # a client\n"
        "  \t eta\t/bin/eta\r\n"
        "dock /bin/desk-client dock 0 330 640 60 A0A040";
    EXPECT(desk_conf_parse(conf, list, 4, &bad) == 3 && bad == 0);
    EXPECT(strcmp(list[0].app_id, "delta") == 0 && strcmp(list[0].path, "/bin/desk-client") == 0);
    EXPECT(strcmp(list[0].argv[0], "/bin/desk-client") == 0 && strcmp(list[0].argv[1], "delta") == 0);
    EXPECT(strcmp(list[0].argv[6], "40A0A0") == 0 && list[0].argv[7] == NULL);
    EXPECT(strcmp(list[1].app_id, "eta") == 0 && strcmp(list[1].path, "/bin/eta") == 0);
    EXPECT(list[1].argv[1] == NULL);
    EXPECT(strcmp(list[2].app_id, "dock") == 0 && strcmp(list[2].argv[2], "0") == 0);
    /* No line at the end, and an empty text. */
    EXPECT(desk_conf_parse("a /b\n", list, 4, &bad) == 1 && bad == 0);
    EXPECT(desk_conf_parse("", list, 4, &bad) == 0 && bad == 0);
    EXPECT(desk_conf_parse("a /b", list, 4, NULL) == 1);
    /* A line with no path, or too many arguments, is left out and counted; the rest stay. */
    EXPECT(desk_conf_parse("only\na /b\nc /d 1 2 3 4 5 6 7 8 9\ne /f 1 2 3 4 5 6 7 8\n", list, 4, &bad) == 2 &&
           bad == 2);
    EXPECT(strcmp(list[0].app_id, "a") == 0 && strcmp(list[1].app_id, "e") == 0);
    EXPECT(strcmp(list[1].argv[8], "8") == 0 && list[1].argv[9] == NULL);
    /* More lines than room: the first ones stay, the others are counted (nothing is written
     * past the array). */
    EXPECT(desk_conf_parse("a /1\nb /2\nc /3\n", list, 2, &bad) == 2 && bad == 1);
    EXPECT(strcmp(list[1].app_id, "b") == 0);
    /* An id of 65 bytes, a path of 128, a line of 256: left out. */
    char big[600];
    memset(big, 'a', 65);
    strcpy(big + 65, " /p\n");
    EXPECT(desk_conf_parse(big, list, 4, &bad) == 0 && bad == 1);
    memset(big, 'a', 64);
    strcpy(big + 64, " /p\n");
    EXPECT(desk_conf_parse(big, list, 4, &bad) == 1 && bad == 0);
    strcpy(big, "x ");
    memset(big + 2, 'p', 128);
    strcpy(big + 130, "\n");
    EXPECT(desk_conf_parse(big, list, 4, &bad) == 0 && bad == 1);
    memset(big, 'a', 300);
    strcpy(big + 300, "\nb /c\n");
    EXPECT(desk_conf_parse(big, list, 4, &bad) == 1 && bad == 1);
    EXPECT(strcmp(list[0].app_id, "b") == 0);
    printf("launch_test: %u checks passed\n", checks);
    return 0;
}
