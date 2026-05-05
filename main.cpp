#define LOG_TAG "hallowd"

#include "hallowd_protocol.h"

#include <android-base/file.h>
#include <android-base/unique_fd.h>
#include <android/activity_manager.h>
#include <android/binder_process.h>
#include <arpa/inet.h>
#include <cutils/sockets.h>
#include <fcntl.h>
#include <ftw.h>
#include <log/log.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>

// ── constants ─────────────────────────────────────────────────────────────

static constexpr int  MAX_EPOLL_EVENTS      = 16;
static constexpr long HALLOW_CLI_TIMEOUT_MS = 30000;
static constexpr long RESTORE_TIMEOUT_MS    = 30000;

static constexpr char CRIU[]      = "/data/local/tmp/criu-aarch64";
static constexpr char DUMP_ROOT[] = "/data/misc/hallowd/dump";

// ── globals ───────────────────────────────────────────────────────────────

static int g_pipe_write = -1;
static AActivityManager_ProcessObserver* g_observer = nullptr;

// The single lmkd client connection.
static int g_lmkd_client = -1;

// Processes that have been hallowed and are awaiting restore on app-switch.
static std::unordered_map<pid_t, uid_t> g_hallowed_procs;

// ── pipe event (binder thread → epoll thread) ─────────────────────────────

enum class EventKind : uint8_t { APP_SWITCH = 1 };
struct PipeEvent { EventKind kind; pid_t pid; uid_t uid; };

// ── helpers ───────────────────────────────────────────────────────────────

static int remove_entry(const char* fpath, const struct stat*, int, struct FTW*) {
    return remove(fpath);
}

static void rmrf(const std::string& path) {
    nftw(path.c_str(), remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

static std::string dump_dir_for(pid_t pid) {
    return std::string(DUMP_ROOT) + "/" + std::to_string(pid);
}

static bool mkdirs(const std::string& path, mode_t mode) {
    for (size_t pos = 1; pos < path.size(); ) {
        pos = path.find('/', pos);
        std::string prefix = (pos == std::string::npos) ? path : path.substr(0, pos);
        if (mkdir(prefix.c_str(), mode) != 0 && errno != EEXIST) return false;
        if (pos != std::string::npos) ++pos;
    }
    return true;
}

static bool read_proc_rss_pages(pid_t pid, long* rss_pages) {
    const std::string path = "/proc/" + std::to_string(pid) + "/statm";
    std::string content;
    if (!android::base::ReadFileToString(path, &content)) {
        ALOGE("failed to read %s: %s", path.c_str(), strerror(errno));
        return false;
    }

    long resident_pages;
    if (sscanf(content.c_str(), "%*ld %ld", &resident_pages) != 1 ||
        resident_pages < 0) {
        ALOGE("failed to parse rss pages from %s: '%s'", path.c_str(), content.c_str());
        return false;
    }

    *rss_pages = resident_pages;
    return true;
}

static bool drain_fd_to_string(int fd, std::string* output) {
    char buffer[4096];
    while (true) {
        ssize_t bytes_read = TEMP_FAILURE_RETRY(read(fd, buffer, sizeof(buffer)));
        if (bytes_read > 0) {
            output->append(buffer, bytes_read);
            continue;
        }
        if (bytes_read == 0) return true;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
        ALOGE("read from hallow cli failed: %s", strerror(errno));
        return false;
    }
}

static void save_hallow_output_to_error_log(const std::string& ddir,
                                            const std::string& output,
                                            pid_t pid) {
    const std::string path = ddir + "/error.log";
    if (!android::base::WriteStringToFile(output, path)) {
        ALOGE("failed to write hallow cli output for pid %d to %s: %s",
              pid, path.c_str(), strerror(errno));
    }
}

// Run criu mem-dump synchronously. Creates the dump directory, forks criu,
// and computes reclaimed pages from the target RSS change in /proc. Returns
// true on successful criu exit, including zero reclaimed pages. Leaves the dump
// dir with combined stdout/stderr in error.log when criu exits nonzero.
static bool run_hallow_cli(pid_t pid, uid_t /*uid*/, int /*oom_score*/, int* reclaimed_pages) {
    std::string ddir = dump_dir_for(pid);
    long rss_before_pages;

    if (!read_proc_rss_pages(pid, &rss_before_pages)) {
        return false;
    }

    if (!mkdirs(ddir, 0755)) {
        ALOGE("mkdirs %s failed: %s", ddir.c_str(), strerror(errno));
        return false;
    }

    int output_pipe[2];
    if (pipe(output_pipe) != 0) {
        ALOGE("pipe for hallow cli failed: %s", strerror(errno));
        rmdir(ddir.c_str());
        return false;
    }

    int flags = fcntl(output_pipe[0], F_GETFL);
    if (flags < 0 || fcntl(output_pipe[0], F_SETFL, flags | O_NONBLOCK) < 0) {
        ALOGE("fcntl for hallow cli output failed: %s", strerror(errno));
        close(output_pipe[0]);
        close(output_pipe[1]);
        rmdir(ddir.c_str());
        return false;
    }

    pid_t child = fork();
    if (child < 0) {
        ALOGE("fork for hallow cli failed: %s", strerror(errno));
        close(output_pipe[0]);
        close(output_pipe[1]);
        rmdir(ddir.c_str());
        return false;
    }

    if (child == 0) {
        dup2(output_pipe[1], STDOUT_FILENO);
        dup2(output_pipe[1], STDERR_FILENO);
        close(output_pipe[0]);
        close(output_pipe[1]);
        setenv("LD_LIBRARY_PATH", "/data/local/tmp", 1);
        execl(CRIU, CRIU, "mem-dump",
              "-t", std::to_string(pid).c_str(),
              "-D", ddir.c_str(),
              nullptr);
        _exit(127);
    }

    close(output_pipe[1]);

    int status = 0;
    long waited_ms = 0;
    bool timed_out = false;
    bool read_failed = false;
    std::string output;
    while (true) {
        pid_t result = TEMP_FAILURE_RETRY(waitpid(child, &status, WNOHANG));
        if (result == child) break;
        if (result < 0) {
            ALOGE("waitpid for hallow cli failed: %s", strerror(errno));
            close(output_pipe[0]);
            rmrf(ddir);
            return false;
        }
        if (!drain_fd_to_string(output_pipe[0], &output)) {
            read_failed = true;
            break;
        }
        if (waited_ms >= HALLOW_CLI_TIMEOUT_MS) { timed_out = true; break; }
        usleep(10 * 1000);
        waited_ms += 10;
    }

    if (read_failed) {
        kill(child, SIGKILL);
        TEMP_FAILURE_RETRY(waitpid(child, &status, 0));
        close(output_pipe[0]);
        rmrf(ddir);
        return false;
    }

    if (timed_out) {
        kill(child, SIGKILL);
        TEMP_FAILURE_RETRY(waitpid(child, &status, 0));
        close(output_pipe[0]);
        ALOGW("hallow cli timed out for pid %d", pid);
        rmrf(ddir);
        return false;
    }

    read_failed = !drain_fd_to_string(output_pipe[0], &output);
    close(output_pipe[0]);
    if (read_failed) {
        rmrf(ddir);
        return false;
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        ALOGW("hallow cli failed for pid %d, status %#x", pid, status);
        save_hallow_output_to_error_log(ddir, output, pid);
        return false;
    }

    long rss_after_pages;
    if (!read_proc_rss_pages(pid, &rss_after_pages)) {
        rmrf(ddir);
        return false;
    }

    long reclaimed = std::max(rss_before_pages - rss_after_pages, 0L);
    *reclaimed_pages = static_cast<int>(std::min(reclaimed, (long)INT32_MAX));
    return true;
}

// Run criu mem-restore synchronously (blocks up to RESTORE_TIMEOUT_MS).
// Cleans up the dump directory on success; leaves it on failure for debugging.
static void run_restore(pid_t pid, uid_t /*uid*/) {
    std::string ddir = dump_dir_for(pid);

    pid_t child = fork();
    if (child < 0) {
        ALOGE("fork for restore failed: %s", strerror(errno));
        return;
    }

    if (child == 0) {
        setenv("LD_LIBRARY_PATH", "/data/local/tmp", 1);
        execl(CRIU, CRIU, "mem-restore",
              "-t", std::to_string(pid).c_str(),
              "-D", ddir.c_str(),
              nullptr);
        _exit(127);
    }

    int status = 0;
    long waited_ms = 0;
    bool timed_out = false;
    while (true) {
        pid_t result = TEMP_FAILURE_RETRY(waitpid(child, &status, WNOHANG));
        if (result == child) break;
        if (result < 0) {
            ALOGE("waitpid for restore failed: %s", strerror(errno));
            return;
        }
        if (waited_ms >= RESTORE_TIMEOUT_MS) { timed_out = true; break; }
        usleep(10 * 1000);
        waited_ms += 10;
    }

    if (timed_out) {
        kill(child, SIGKILL);
        TEMP_FAILURE_RETRY(waitpid(child, &status, 0));
        ALOGW("restore timed out for pid %d, dump dir left at %s", pid, ddir.c_str());
        return;
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        ALOGW("restore failed for pid %d status %#x, dump dir left at %s",
              pid, status, ddir.c_str());
        return;
    }

    rmrf(ddir);
    ALOGI("restored pid %d, cleaned up %s", pid, ddir.c_str());
}

// ── event handlers ────────────────────────────────────────────────────────

static void notify_lmkd_restore(pid_t pid, uid_t uid) {
    if (g_lmkd_client < 0) return;
    HallowMsg msg{};
    msg.cmd      = htonl(static_cast<int32_t>(HallowCmd::RESTORE));
    msg.pid      = htonl(static_cast<int32_t>(pid));
    msg.uid      = htonl(static_cast<int32_t>(uid));
    msg.oom_score = 0;
    msg.rss_kb   = 0;
    if (send(g_lmkd_client, &msg, sizeof(msg), MSG_NOSIGNAL) < 0)
        ALOGE("send RESTORE failed: %s", strerror(errno));
}

static void handle_app_switch(pid_t pid, uid_t uid) {
    ALOGI("app_switch pid=%d uid=%d", pid, uid);
    auto it = g_hallowed_procs.find(pid);
    if (it != g_hallowed_procs.end()) {
        ALOGI("restoring hallowed pid=%d", pid);
        run_restore(pid, it->second);
        notify_lmkd_restore(pid, it->second);
        g_hallowed_procs.erase(it);
    }
}

static void notify_lmkd_hallow_failure(int client_fd, const HallowMsg& req) {
    HallowMsg failure{};
    failure.cmd       = htonl(static_cast<int32_t>(HallowCmd::ACK));
    failure.pid       = req.pid;   // already in network byte order
    failure.uid       = req.uid;
    failure.oom_score = req.oom_score;
    failure.rss_kb    = 0;
    if (send(client_fd, &failure, sizeof(failure), MSG_NOSIGNAL) < 0)
        ALOGE("send hallow failure failed: %s", strerror(errno));
}

static void handle_hallow_request(int client_fd, const HallowMsg& req) {
    pid_t pid     = static_cast<pid_t>(ntohl(req.pid));
    uid_t uid     = static_cast<uid_t>(ntohl(req.uid));
    int oom_score = ntohl(req.oom_score);

    ALOGI("hallow request pid=%d uid=%d oom=%d", pid, uid, oom_score);

    int reclaimed = 0;
    bool ok = run_hallow_cli(pid, uid, oom_score, &reclaimed);

    if (ok) {
        g_hallowed_procs[pid] = uid;
        ALOGI("hallowed pid=%d reclaimed=%d pages", pid, reclaimed);
    } else {
        ALOGW("hallow failed for pid=%d, reporting failure to lmkd", pid);
        notify_lmkd_hallow_failure(client_fd, req);
    }
}

// ── ProcessObserver setup ─────────────────────────────────────────────────

static void init_observer() {
    // cookie must be non-null (_Nonnull); use a dummy sentinel value
    g_observer = AActivityManager_createProcessObserver(reinterpret_cast<void*>(1));
    if (!g_observer) { ALOGE("failed to create ProcessObserver"); return; }

    AActivityManager_ProcessObserver_setOnForegroundActivitiesChanged(
        g_observer,
        [](pid_t pid, uid_t uid, AActivityManager_ForegroundActivitiesState state,
           void* /*cookie*/) {
            if (state != AACTIVITYMANAGER_HAS_FOREGROUND_ACTIVITIES) return;
            PipeEvent ev{EventKind::APP_SWITCH, pid, uid};
            // write(2) on a pipe with len <= PIPE_BUF is atomic
            if (write(g_pipe_write, &ev, sizeof(ev)) < 0)
                ALOGE("pipe write failed: %s", strerror(errno));
        });

    binder_status_t status = AActivityManager_registerProcessObserver(g_observer);
    if (status != STATUS_OK)
        ALOGE("registerProcessObserver failed: %d", status);
    else
        ALOGI("registered ProcessObserver");
}

// ── main ──────────────────────────────────────────────────────────────────

int main() {
    ALOGI("starting");

    // Pipe: binder thread writes, epoll thread reads.
    int pipe_fds[2];
    if (pipe2(pipe_fds, O_CLOEXEC | O_NONBLOCK) < 0) {
        ALOGE("pipe2: %s", strerror(errno));
        return 1;
    }
    g_pipe_write = pipe_fds[1];

    // Prefer the socket pre-opened by init; fall back to creating it directly
    // (e.g. when running manually or with SELinux disabled during testing).
    int server_fd = android_get_control_socket("hallowd");
    if (server_fd < 0) {
        ALOGE("android_get_control_socket: %s", strerror(errno));
        return 1;
    }
    if (listen(server_fd, 4) < 0) {
        ALOGE("listen: %s", strerror(errno));
        return 1;
    }

    android::base::unique_fd epfd(epoll_create1(EPOLL_CLOEXEC));
    if (epfd < 0) {
        ALOGE("epoll_create1: %s", strerror(errno));
        return 1;
    }

    auto epoll_add = [&](int fd, uint64_t data) {
        epoll_event ev{};
        ev.events   = EPOLLIN;
        ev.data.u64 = data;
        return epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
    };

    // data tag conventions: 0 = pipe, 1 = server socket, 2 = lmkd client
    epoll_add(pipe_fds[0], 0);
    epoll_add(server_fd, 1);

    // Start binder thread pool so system_server can deliver callbacks to us.
    ABinderProcess_startThreadPool();

    // Register the ProcessObserver — callbacks will write into the pipe.
    init_observer();

    ALOGI("entering event loop");
    std::array<epoll_event, MAX_EPOLL_EVENTS> events;

    while (true) {
        int n = epoll_wait(epfd, events.data(), MAX_EPOLL_EVENTS, -1);
        if (n < 0) {
            if (errno == EINTR) continue;
            ALOGE("epoll_wait: %s", strerror(errno));
            break;
        }

        for (int i = 0; i < n; i++) {
            uint64_t tag = events[i].data.u64;

            if (tag == 0) {
                // Wakeup pipe — app switch event from binder thread.
                PipeEvent ev{};
                ssize_t r = read(pipe_fds[0], &ev, sizeof(ev));
                if (r == sizeof(ev) && ev.kind == EventKind::APP_SWITCH)
                    handle_app_switch(ev.pid, ev.uid);

            } else if (tag == 1) {
                // New lmkd client connecting.
                int client = accept4(server_fd, nullptr, nullptr, SOCK_CLOEXEC);
                if (client < 0) {
                    ALOGE("accept4: %s", strerror(errno));
                    continue;
                }
                // Replace any existing connection (lmkd restarts are possible).
                if (g_lmkd_client >= 0) {
                    ALOGW("replacing existing lmkd connection");
                    epoll_ctl(epfd, EPOLL_CTL_DEL, g_lmkd_client, nullptr);
                    close(g_lmkd_client);
                }
                g_lmkd_client = client;
                epoll_add(client, 2);
                ALOGI("lmkd connected");

            } else {
                // Data from lmkd.
                if (events[i].events & (EPOLLHUP | EPOLLERR)) {
                    ALOGI("lmkd disconnected");
                    epoll_ctl(epfd, EPOLL_CTL_DEL, g_lmkd_client, nullptr);
                    close(g_lmkd_client);
                    g_lmkd_client = -1;
                    continue;
                }

                HallowMsg req{};
                ssize_t r = recv(g_lmkd_client, &req, sizeof(req), MSG_WAITALL);
                if (r <= 0) {
                    ALOGI("lmkd closed connection");
                    epoll_ctl(epfd, EPOLL_CTL_DEL, g_lmkd_client, nullptr);
                    close(g_lmkd_client);
                    g_lmkd_client = -1;
                    continue;
                }
                if (r == sizeof(req) &&
                    ntohl(req.cmd) == static_cast<int32_t>(HallowCmd::HALLOW)) {
                    handle_hallow_request(g_lmkd_client, req);
                }
            }
        }
    }

    AActivityManager_destroyProcessObserver(g_observer);
    return 0;
}
