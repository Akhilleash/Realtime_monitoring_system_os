📁 Real-Time File & Process Monitoring System
📌 Overview

This project is a Real-Time File and Process Behavior Monitoring System built on Linux using inotify, /proc, and signals.

It monitors a directory for file modifications, correlates them with the responsible process, applies behavior-based scoring, and takes action (SIGKILL or file blocking) when suspicious activity is detected.

🎯 Key Features

Real-time file monitoring using inotify

Identifies processes modifying files

Behavior-based scoring system

Detects automated / malicious file write loops

Attempts SIGKILL on malicious processes

Falls back to file access blocking when kill is unsafe

Avoids false positives (CPU-only tasks ignored)

📁 Project Structure
ospro_final/
│
├── src/
│   ├── main.c
│   ├── watcher.c
│   ├── process.c
│   └── scoring.c
│
├── include/
│   ├── watcher.h
│   ├── process.h
│   └── scoring.h
│
├── monitor        # compiled binary
└── README.md

⚙️ System Requirements

Linux / Ubuntu / WSL2

GCC compiler

inotify (built-in on Linux)

Install requirements:

sudo apt update
sudo apt install build-essential

🚨 IMPORTANT BEFORE RUNNING (MUST READ)
❗ This project uses absolute paths

You MUST update them on every new system.

If you do not change these paths, the program will NOT work.

🔧 REQUIRED PATH CHANGES (VERY IMPORTANT)
1️⃣ Change the monitored directory path

Open:

src/watcher.c


Find:

start_watching("/home/akhilleash/watch");


🔴 Change it to your username:

start_watching("/home/<your-username>/watch");


Example:

start_watching("/home/student/watch");

2️⃣ Change the monitored file path (CRITICAL)

Open:

src/scoring.c


Find:

#define WATCH_FILE "/home/akhilleash/watch/test.txt"


🔴 Change it to match your system:

#define WATCH_FILE "/home/<your-username>/watch/test.txt"


⚠️ If this path does not match the watched directory,
file blocking and SIGKILL fallback will NOT work.

📂 Setup Instructions

Create the directory to monitor:

mkdir -p ~/watch
touch ~/watch/test.txt

🔧 Compilation

From the project root:

gcc -c src/main.c -Iinclude
gcc -c src/watcher.c -Iinclude
gcc -c src/process.c -Iinclude
gcc -c src/scoring.c -Iinclude

gcc main.o watcher.o process.o scoring.o -o monitor

▶️ Running the Program
./monitor

🧪 Test Cases (For Demo)
✅ Normal User Edit
nano ~/watch/test.txt


✔ Classified as SAFE

⚠️ Repeated Writes
echo "hi" >> ~/watch/test.txt
echo "hi" >> ~/watch/test.txt


✔ Warning, score increases slowly

🚨 Infinite Loop (Malicious)
bash -c 'while true; do echo "attack" >> test.txt; done' &


✔ Score exceeds threshold
✔ SIGKILL attempted
✔ File blocked if kill fails

🚫 CPU-Only Process (Ignored)
yes > /dev/null &


✔ No file modification
✔ Correctly ignored

💀 SIGKILL Behavior (Important Note)

SIGKILL works only for long-running processes

Short-lived commands (like echo) may exit before kill

In such cases, the system blocks file access instead

This is correct OS behavior, not a bug.

🧠 OS Concepts Demonstrated

inotify (file monitoring)

/proc filesystem (process info)

Signals (SIGKILL)

File permission enforcement

Behavior-based detection

False-positive avoidance

⚠️ Known Limitations (Mention in Viva)

Cannot reliably kill interactive shell loops

CPU usage is correlated only with file-writing processes

File blocking is used as safe fallback

🚀 Future Enhancements

Kernel-level implementation (xv6 / eBPF)

Network activity monitoring

Configurable policy files

Dashboard visualization

🏁 Final Note

This project demonstrates OS-aware security design by preventing damage rather than blindly terminating processes.

✅ Why this README is now correct

Path dependency clearly explained

Failure case documented

Examiner-proof

Works on any Linux system after path change

If you want next, I can:

shorten this for submission

generate PPT slides

write viva Q&A

add a config file to avoid hardcoded paths