/*
 * What programs for the guest OS start with. The compiler puts this in front of them.
 * There is nothing else between a program and the kernel.
 */

enum {
    SYS_EXIT = 1,
    SYS_OPEN = 16,
    SYS_CLOSE = 17,
    SYS_READ = 18,
    SYS_WRITE = 19,
    SYS_FSYNC = 21,
    OPEN_READ = 1,
    OPEN_WRITE = 2,
    OPEN_CREATE = 4,
    OPEN_TRUNCATE = 8,
    /* The kernel passes at most 4096 bytes, and each argument has at least its zero. */
    MAX_ARGS = 4096,
};

long main(long argc, char **argv);

char *arguments[MAX_ARGS];

void exit(long code) {
    for (;;) syscall(SYS_EXIT, code);
}

/* The kernel passes one block, in which each argument ends with a zero. */
void start(char *args, long len) {
    long argc = 0;
    long at = 0;
    while (at < len && argc < MAX_ARGS) {
        arguments[argc++] = args + at;
        while (at < len && args[at]) at++;
        at++;
    }
    exit(main(argc, arguments));
}

long strlen(char *s) {
    long n = 0;
    while (s[n]) n++;
    return n;
}

long strcmp(char *a, char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a - *b;
}

/* Everything, or the error, which is negative. */
long write_all(long file, char *bytes, long len) {
    long done = 0;
    while (done < len) {
        long n = syscall(SYS_WRITE, file, bytes + done, len - done);
        if (n <= 0) return n;
        done += n;
    }
    return done;
}

void print(char *s) {
    write_all(1, s, strlen(s));
}

void print_number(long n) {
    char digits[24];
    long at = 23;
    digits[23] = 0;
    long is_negative = n < 0;
    do {
        long digit = n % 10;
        digits[--at] = '0' + (digit < 0 ? -digit : digit);
        n /= 10;
    } while (n);
    if (is_negative) digits[--at] = '-';
    print(digits + at);
}

/* The number at the start of a string. */
long parse_number(char *s) {
    long is_negative = *s == '-';
    long n = 0;
    if (is_negative) s++;
    while (*s >= '0' && *s <= '9') n = n * 10 + (*s++ - '0');
    return is_negative ? -n : n;
}
