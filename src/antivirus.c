#include <stdio.h>
#include <string.h>

#include "antivirus.h"

/* --------------------------------------------------
   Run clamscan and parse output
-------------------------------------------------- */
int scan_file_with_clamav(const char *filepath)
{
    char command[512];
    snprintf(command, sizeof(command),
             "clamscan %s 2>/dev/null", filepath);

    FILE *fp = popen(command, "r");
    if (!fp)
        return -1;

    char line[512];
    int infected = 0;

    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, "FOUND")) {
            infected = 1;
            break;
        }
    }

    pclose(fp);
    return infected;
}
