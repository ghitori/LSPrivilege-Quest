/* Staged ksud wrapper: forwards to ksud.real, records its version, and
 * optionally runs soft-reboot after a successful late-load. */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int self_dir(char *out, size_t cap)
{
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0 || (size_t)n >= sizeof(self))
        return -1;
    self[n] = '\0';
    char *slash = strrchr(self, '/');
    if (!slash)
        return -1;
    *slash = '\0';
    return snprintf(out, cap, "%s", self) < (int)cap ? 0 : -1;
}

static int late_load_running(void)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    struct dirent *e;
    char path[64], buf[256];
    int found = 0;
    const pid_t self = getpid();
    while ((e = readdir(d)) != NULL) {
        char *end;
        long pid = strtol(e->d_name, &end, 10);
        if (*end || pid == self)
            continue;
        snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            continue;
        int n = (int)read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0)
            continue;
        buf[n] = '\0';
        for (int i = 0; i < n; i++)
            if (!buf[i])
                buf[i] = ' ';
        if (strstr(buf, "ksud") && strstr(buf, "late-load")) {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static void log_failure(const char *ksud, int status)
{
    int fd = open("/data/local/tmp/lsprivilege-post-root.log",
                  O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0)
        return;
    char buf[256];
    int n = snprintf(buf, sizeof(buf), "ksud=%s status=0x%x\n",
                     ksud ? ksud : "(null)", status);
    if (n > 0)
        (void)write(fd, buf, (size_t)n);
    close(fd);
}

static void record_ksud_version(const char *real, const char *dir)
{
    int pfd[2];
    if (pipe(pfd) != 0)
        return;
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        execl(real, "ksud", "--version", NULL);
        _exit(127);
    }
    close(pfd[1]);
    if (pid < 0) {
        close(pfd[0]);
        return;
    }
    char buf[256] = {};
    ssize_t n = read(pfd[0], buf, sizeof(buf) - 1);
    close(pfd[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (n <= 0)
        return;
    buf[n] = '\0';
    char raw[64] = {};
    if (sscanf(buf, "ksud %63s", raw) != 1 || raw[0] == '\0')
        return;
    char version[80];
    if (raw[0] == 'v')
        snprintf(version, sizeof(version), "%s\n", raw);
    else
        snprintf(version, sizeof(version), "v%s\n", raw);

    const char *targets[2] = {
        "/data/user/0/com.ghitori.lsprivilege/files/.lsprivilege_ksud_version",
        NULL,
    };
    char local[PATH_MAX];
    if (dir && snprintf(local, sizeof(local), "%s/ksud_version", dir) < (int)sizeof(local))
        targets[1] = local;
    for (int i = 0; i < 2; i++) {
        if (!targets[i])
            continue;
        int fd = open(targets[i], O_WRONLY | O_CREAT | O_TRUNC, 0666);
        if (fd < 0)
            continue;
        ssize_t w = write(fd, version, strlen(version));
        (void)w;
        fchmod(fd, 0666);
        close(fd);
    }
}

static void soft_reboot_worker(const char *real)
{
    sleep(1);
    for (int i = 0; i < 30 && late_load_running(); i++)
        sleep(1);
    pid_t pid = fork();
    if (pid == 0) {
        int cf = open("/proc/self/attr/exec", O_WRONLY);
        if (cf >= 0) {
            const char ctx[] = "u:r:ksu:s0";
            ssize_t w = write(cf, ctx, sizeof(ctx) - 1);
            (void)w;
            close(cf);
        }
        execl(real, "ksud", "soft-reboot", NULL);
        if (strcmp(real, "/data/adb/ksud") != 0)
            execl("/data/adb/ksud", "ksud", "soft-reboot", NULL);
        _exit(127);
    }
    if (pid < 0)
        return;
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        log_failure(real, status);
}

int main(int argc, char **argv)
{
    char dir[PATH_MAX], real[PATH_MAX], flag[PATH_MAX];
    if (self_dir(dir, sizeof(dir)) != 0)
        return 127;
    if (snprintf(real, sizeof(real), "%s/ksud.real", dir) >= (int)sizeof(real))
        return 127;
    if (snprintf(flag, sizeof(flag), "%s/soft_reboot", dir) >= (int)sizeof(flag))
        return 127;

    pid_t pid = fork();
    if (pid < 0)
        return 1;
    if (pid == 0) {
        argv[0] = real;
        execv(real, argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0)
        return 1;
    int rc = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    int is_late_load = argc > 1 && strcmp(argv[1], "late-load") == 0;
    if (rc == 0 && is_late_load)
        record_ksud_version(real, dir);
    if (rc == 0 && is_late_load && access(flag, F_OK) == 0) {
        pid_t worker = fork();
        if (worker == 0) {
            soft_reboot_worker(real);
            _exit(0);
        }
    }
    return rc;
}
