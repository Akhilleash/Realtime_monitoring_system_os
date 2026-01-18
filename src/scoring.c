#include <stdio.h>
#include <time.h>
#include <sys/stat.h>
#include <signal.h>
#include <errno.h>
#include <string.h>   // for strerror()
#include "scoring.h"

/* ================= CONFIG ================= */

#define TIME_WINDOW           2       // seconds
#define RAPID_WRITE_LIMIT     5
#define HIGH_CPU_JIFFIES     50
#define SCORE_THRESHOLD      10

#define WATCH_FILE "/home/akhilleash/watch/test.txt"

/* ================= GLOBAL STATE ================= */

static time_t window_start = 0;
static int write_count = 0;
static int total_score = 0;
static int suspicious = 0;

static long last_cpu_time = 0;

/* ================= CPU USAGE ================= */

long get_cpu_time(int pid)
{
    char path[64], buf[1024];
    long utime = 0, stime = 0;

    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *fp = fopen(path, "r");
    if (!fp)
        return -1;

    fgets(buf, sizeof(buf), fp);
    fclose(fp);

    sscanf(buf,
        "%*d %*s %*c "
        "%*d %*d %*d %*d %*d "
        "%*u %*u %*u %*u %*u "
        "%ld %ld",
        &utime, &stime);

    return utime + stime;
}

/* ================= FALLBACK DEFENSE ================= */

void block_file()
{
    chmod(WATCH_FILE, 0444);
}

/* ================= SCORING CORE ================= */

void update_score(int pid)
{
    if (suspicious)
        return;

    time_t now = time(NULL);

    /* ---------- time window tracking ---------- */
    if (window_start == 0)
        window_start = now;

    if (now - window_start <= TIME_WINDOW)
        write_count++;
    else {
        window_start = now;
        write_count = 1;
    }

    /* ---------- base scoring ---------- */
    total_score += 1;

    /* ---------- CPU tracking ---------- */
    long cpu_now = get_cpu_time(pid);
    long cpu_delta = 0;

    if (cpu_now > 0 && last_cpu_time > 0)
        cpu_delta = cpu_now - last_cpu_time;

    last_cpu_time = cpu_now;

    /* ---------- OUTPUT ---------- */
    printf("\n============================================\n");
    printf(" FILE BEHAVIOR ANALYSIS\n");
    printf("============================================\n");
    printf(" PID Observed       : %d\n", pid);
    printf(" Writes in %d sec   : %d\n", TIME_WINDOW, write_count);
    printf(" CPU Δ (writer)    : %ld jiffies\n", cpu_delta);

    /* ---------- CASES ---------- */

    if (write_count < 3) {
        printf("\n[CASE] NORMAL USER ACTIVITY\n");
        printf(" Reason : Low modification rate\n");
        printf(" Score  : %d / %d\n", total_score, SCORE_THRESHOLD);
        return;
    }

    if (write_count >= 3 && write_count < RAPID_WRITE_LIMIT) {
        printf("\n[CASE] REPEATED FILE ACCESS\n");
        printf(" Reason : Periodic modifications\n");
        printf(" Score  : %d / %d\n", total_score, SCORE_THRESHOLD);
        return;
    }

    /* ---------- RAPID WRITES ---------- */
    if (write_count >= RAPID_WRITE_LIMIT) {
        total_score += 4;

        if (cpu_delta >= HIGH_CPU_JIFFIES)
            total_score += 3;

        printf("\n[CASE] MALICIOUS FILE ACTIVITY\n");
        printf(" Reason : Rapid uncontrolled writes\n");
        printf(" Score  : %d / %d\n", total_score, SCORE_THRESHOLD);
    }

    /* ---------- THRESHOLD ---------- */
    if (total_score >= SCORE_THRESHOLD) {
        printf("\n[ALERT] THRESHOLD EXCEEDED\n");
        printf(" Attempting SIGKILL on PID %d...\n", pid);

        if (kill(pid, SIGKILL) == 0) {
            printf(" [SUCCESS] Process terminated using SIGKILL\n");
        } else {
            printf(" [FAILED] SIGKILL failed (%s)\n", strerror(errno));
            printf(" [FALLBACK] Blocking file access\n");
            block_file();
        }

        suspicious = 1;
    }
}

/* ================= QUERY ================= */

int is_suspicious(void)
{
    return suspicious;
}

