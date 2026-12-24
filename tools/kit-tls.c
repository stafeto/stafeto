/* A program whose thread-locals are aligned above 16, linked statically and
   dynamically: the main thread and two threads read the initial value and the
   address. */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

_Alignas(64) _Thread_local int aligned = 0x5a5a;
_Alignas(64) _Thread_local int zeroed;
_Thread_local int plain = 7;

static int check(const char *who)
{
    int bad = 0;
    if (((uintptr_t)&aligned) % 64 != 0) {
        printf("%s: aligned at %p\n", who, (void *)&aligned);
        bad = 1;
    }
    if (((uintptr_t)&zeroed) % 64 != 0) {
        printf("%s: zeroed at %p\n", who, (void *)&zeroed);
        bad = 1;
    }
    if (((uintptr_t)__builtin_thread_pointer()) % 64 != 0) {
        printf("%s: thread pointer %p\n", who, __builtin_thread_pointer());
        bad = 1;
    }
    if (aligned != 0x5a5a || zeroed != 0 || plain != 7) {
        printf("%s: values %x %x %d\n", who, aligned, zeroed, plain);
        bad = 1;
    }
    aligned = 1;
    zeroed = 2;
    plain = 3;
    if (aligned != 1 || zeroed != 2 || plain != 3) {
        printf("%s: stores lost\n", who);
        bad = 1;
    }
    return bad;
}

static void *worker(void *arg)
{
    return (void *)(intptr_t)check(arg);
}

int main(void)
{
    int bad = check("main");
    pthread_t t[2];
    static const char *names[2] = {"first", "second"};
    for (int i = 0; i < 2; i++)
        if (pthread_create(&t[i], 0, worker, (void *)names[i]))
            return 2;
    for (int i = 0; i < 2; i++) {
        void *r;
        if (pthread_join(t[i], &r))
            return 2;
        bad |= (int)(intptr_t)r;
    }
    if (bad)
        return 1;
    puts("kit tls ok");
    return 0;
}
