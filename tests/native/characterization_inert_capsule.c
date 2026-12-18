/* Ordinary inert smoke check; not a provider or token implementation. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

static int process_is_bounded(void) {
    FILE *status = fopen("/proc/self/status", "r");
    if (!status) return 0;
    char line[256];
    int caps = 0, nnp = 0, seccomp = 0;
    while (fgets(line, sizeof(line), status)) {
        unsigned long value;
        if (sscanf(line, "CapEff: %lx", &value) == 1) caps = value == 0;
        if (sscanf(line, "NoNewPrivs: %lu", &value) == 1) nnp = value == 1;
        if (sscanf(line, "Seccomp: %lu", &value) == 1) seccomp = value == 2;
    }
    fclose(status);
    return caps && nnp && seccomp;
}

static int separated_namespaces(void) {
    const char *names[] = { "mnt", "net", "pid", "user", "ipc", "uts" };
    const char *variables[] = { "P11_OUTER_MNT", "P11_OUTER_NET", "P11_OUTER_PID",
                                "P11_OUTER_USER", "P11_OUTER_IPC", "P11_OUTER_UTS" };
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char path[32], target[128];
        const char *outer = getenv(variables[i]);
        snprintf(path, sizeof(path), "/proc/self/ns/%s", names[i]);
        ssize_t count = readlink(path, target, sizeof(target) - 1);
        if (!outer || count <= 0) return 0;
        target[count] = '\0';
        if (!strcmp(target, outer)) return 0;
    }
    return 1;
}

int main(void) {
    if (!separated_namespaces()) return 13;
    if (!process_is_bounded()) return 1;
    if (!getenv("SOFTHSM2_CONF") || strcmp(getenv("SOFTHSM2_CONF"), "/fixture/softhsm2.conf")) return 2;
    if (getenv("P11_PIN") || getenv("PYTHONPATH") || getenv("SSH_AUTH_SOCK")) return 3;
    if (!access("/etc/passwd", F_OK) || !access("/home", F_OK) || !access("/var", F_OK) ||
        !access("/workspace", F_OK) || !access("/usr", F_OK) || !access("/dev/tpm0", F_OK)) return 4;
    if (socket(AF_UNIX, SOCK_STREAM, 0) != -1 || errno != EPERM) return 5;
    if (socket(AF_INET, SOCK_STREAM, 0) != -1 || errno != EPERM) return 6;
    int fd = open("/capsule/input", O_RDONLY | O_NOFOLLOW);
    char data[32] = {0};
    if (fd < 0 || read(fd, data, sizeof(data)) != 16 || strcmp(data, "inert input only")) return 7;
    struct statvfs filesystem;
    if (fstatvfs(fd, &filesystem) || !(filesystem.f_flag & ST_RDONLY)) return 8;
    close(fd);
    if (open("/capsule/input", O_WRONLY | O_NOFOLLOW) != -1 || (errno != EROFS && errno != EACCES)) return 8;
    struct stat info;
    if (stat("/fixture/tokens", &info) || (info.st_mode & 0777) != 0700) return 9;
    DIR *directory = opendir("/fixture/tokens");
    if (!directory) return 10;
    struct dirent *entry;
    while ((entry = readdir(directory))) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) return 11;
    }
    closedir(directory);
    fd = open("/fixture/tokens/standin", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0 || write(fd, "inert", 5) != 5 || close(fd)) return 12;
    puts("isolated inert capsule confirmed");
    return 0;
}
