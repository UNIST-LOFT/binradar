/* Benign native SYSTEM cases exercising the real GPE plugin and host runner. */
#define TAOSC_DEST 0
#include "br_general_patch.c"

int main(int argc, char **argv, char **envp)
{
    init(argc, (const char *const *)argv, envp);
    if (argc != 2) return 90;
    int input = open(argv[1], O_RDONLY, 0);
    unsigned char mode = 0;
    if (input < 0 || read(input, &mode, 1) != 1) return 91;
    close(input);
    /* Writes must stay in the runner's private working directory. */
    int marker = open("guest-created", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (marker >= 0) close(marker);
    if (mode == '!') __builtin_trap();
    if (mode == 'e') {
        /* Keep only stderr usable: a header is not a successful zero-hit run. */
        close(patch_fd);
        close(gpe_fd);
        gpe_fail("controlled capture failure");
    }
    if (mode == 'x') return 125; /* A genuine guest exit is not a plugin fault. */
    unsigned hits = mode == 't' ? 1 : mode >= '0' && mode <= '9' ? mode - '0' : 0;
    for (unsigned i = 0; i < hits; ++i) {
        struct STATE state = {.rax = i, .rip = 0x1000};
        dest(&state);
    }
    if (mode == 't') for (;;) __asm__ volatile ("" ::: "memory");
    return 17;
}
