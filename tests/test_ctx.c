/* SPDX-License-Identifier: MIT OR GPL-3.0-only */
/* test_ctx.c
** libstrophe XMPP client library -- test routines for the library run-time
*context
**
** Copyright (C) 2005-2009 Collecta, Inc.
**
**  This software is provided AS-IS with no warranty, either express
**  or implied.
**
**  This program is dual licensed under the MIT or GPLv3 licenses.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "strophe.h"
#include "common.h"

static int log_called = 0;
static int mem_alloc_called = 0;
static int mem_free_called = 0;
static int mem_realloc_called = 0;

void *my_alloc(size_t size, void *userdata)
{
    (void)userdata;

    mem_alloc_called++;
    return malloc(size);
}

void my_free(void *p, void *userdata)
{
    (void)userdata;

    mem_free_called++;
    return free(p);
}

void *my_realloc(void *p, size_t size, void *userdata)
{
    (void)userdata;

    mem_realloc_called++;
    return realloc(p, size);
}

void my_logger(void *userdata,
               xmpp_log_level_t level,
               const char *area,
               const char *msg)
{
    if (strcmp((char *)userdata, "asdf") == 0 && level == XMPP_LEVEL_DEBUG &&
        strcmp(area, "test") == 0 && strcmp(msg, "hello") == 0)
        log_called++;
}

int main()
{
    size_t n;
    xmpp_ctx_t *ctx;
    xmpp_mem_t mymem;
    xmpp_log_t mylog;
    char my_str[5] = "asdf";
    void *testptr1, *testptr2, *testptrs[1000];

    ctx = xmpp_ctx_new(NULL, NULL);
    if (ctx == NULL)
        return 1;

    /* destroy context */
    xmpp_ctx_free(ctx);

    /* setup our memory handler */
    mymem.alloc = my_alloc;
    mymem.free = my_free;
    mymem.realloc = my_realloc;

    /* setup our logger */
    mylog.handler = my_logger;
    mylog.userdata = my_str;

    ctx = xmpp_ctx_new(&mymem, &mylog);
    strophe_debug(ctx, "test", "hello");

    testptr1 = strophe_alloc(ctx, 1024);
    if (testptr1 == NULL) {
        xmpp_ctx_free(ctx);
        return 1;
    }

    testptr2 = strophe_realloc(ctx, testptr1, 2048);
    if (testptr2 == NULL) {
        strophe_free(ctx, testptr1);
        xmpp_ctx_free(ctx);
        return 1;
    }

    strophe_free(ctx, testptr2);

    testptr1 = xmpp_conn_new(ctx);
    if (testptr1 == NULL) {
        xmpp_ctx_free(ctx);
        return 1;
    }
    xmpp_conn_release(testptr1);
    xmpp_ctx_free(ctx);

    ctx = xmpp_ctx_new(&mymem, &mylog);

    for (n = 0; n < ARRAY_SIZE(testptrs); ++n) {
        testptrs[n] = xmpp_conn_new(ctx);
        if (testptrs[n] == NULL)
            break;
    }
    if (n != ARRAY_SIZE(testptrs)) {
        printf("Failed to allocate conn object %zu\n", n);
        return 1;
    }
    for (; n-- > 0;) {
        xmpp_conn_release(testptrs[n]);
    }
    xmpp_ctx_shrink(ctx);

    xmpp_ctx_free(ctx);

    /* check for test failure */
    if (!(log_called && mem_alloc_called && mem_realloc_called &&
          mem_free_called)) {
        printf("%d, %d, %d, %d\n", log_called, mem_alloc_called,
               mem_realloc_called, mem_free_called);
        return 1;
    }

    return 0;
}
