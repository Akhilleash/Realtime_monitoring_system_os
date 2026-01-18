#include <stdio.h>
#include "watcher.h"

int main()
{
    printf("=== Real-Time File & Process Monitoring System ===\n");

    start_watching("/home/akhilleash/watch");

    return 0;
}

