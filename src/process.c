#include <stdio.h>
#include <stdlib.h>
#include "process.h"

int find_process_using_file(const char *filepath)
{
    char command[512];
    char pname[128];
    int pid = -1;

    // Use plain lsof on the FILE (correct)
    snprintf(command, sizeof(command),
             "lsof %s 2>/dev/null | awk 'NR==2 {print $1, $2}'",
             filepath);

    FILE *fp = popen(command, "r");
    if (!fp)
        return -1;

    if (fscanf(fp, "%s %d", pname, &pid) == 2) {
        printf("[PROCESS] %s (PID: %d)\n", pname, pid);
    }

    pclose(fp);
    return pid;
}

