#include <stdio.h>
#include <sys/inotify.h>
#include <unistd.h>
#include <string.h>
#include <time.h>

#include "watcher.h"
#include "process.h"
#include "scoring.h"

#define EVENT_SIZE   (sizeof(struct inotify_event))
#define EVENT_BUF_LEN (1024 * (EVENT_SIZE + 16))

static void print_time()
{
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    printf("%02d:%02d:%02d", t->tm_hour, t->tm_min, t->tm_sec);
}

void start_watching(const char *path)
{
    int fd = inotify_init();
    if (fd < 0) {
        perror("inotify_init");
        return;
    }

    inotify_add_watch(fd, path, IN_MODIFY);

    char buffer[EVENT_BUF_LEN];
    int logical_count = 0;

    printf("============================================================\n");
    printf(" REAL-TIME FILE & PROCESS MONITORING SYSTEM\n");
    printf("============================================================\n");
    printf(" Watching Directory : %s\n", path);
    printf("============================================================\n");

    while (1) {
        int length = read(fd, buffer, EVENT_BUF_LEN);
        int i = 0;

        while (i < length) {
            struct inotify_event *event =
                (struct inotify_event *)&buffer[i];

            if (event->len && (event->mask & IN_MODIFY)) {

                /* ignore editor temp files */
                if (strstr(event->name, ".swp")) {
                    i += EVENT_SIZE + event->len;
                    continue;
                }

                logical_count++;

                printf("\n------------------------------------------------------------\n");
                printf("[FILE EVENT]\n");
                printf(" File Name     : %s\n", event->name);
                printf(" Event Type    : MODIFIED\n");
                printf(" Logical Count : %d\n", logical_count);
                printf(" Time          : ");
                print_time();
                printf("\n");

                /* ALWAYS attempt to find writer */
                char fullpath[512];
                snprintf(fullpath, sizeof(fullpath),
                         "%s/%s", path, event->name);

                int pid = find_process_using_file(fullpath);

                if (pid > 0) {
                    update_score(pid);
                } else {
                    /* THIS IS IMPORTANT FOR CPU-ONLY CASE */
                    printf("\n[INFO]\n");
                    printf(" No persistent writer process found\n");
                    printf(" Possible short-lived command (echo / shell)\n");
                }

                /* STOP if scoring says malicious */
                if (is_suspicious()) {
                    printf("\n============================================================\n");
                    printf(" MONITOR STATUS : STOPPED AFTER ALERT\n");
                    printf("============================================================\n");
                    close(fd);
                    return;
                }
            }

            i += EVENT_SIZE + event->len;
        }
    }
}

