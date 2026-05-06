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
#include <processgroup/processgroup.h>
#include <processgroup/sched_policy.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

// ── constants ─────────────────────────────────────────────────────────────

static constexpr int  MAX_EPOLL_EVENTS      = 16;
static constexpr int  MAX_HALLOW_JOBS       = 4;
static constexpr long HALLOW_CLI_TIMEOUT_MS = 30000;
static constexpr long RESTORE_TIMEOUT_MS    = 30000;
static constexpr uint64_t EPOLL_TAG_PIPE    = 0;
static constexpr uint64_t EPOLL_TAG_SERVER  = 1;
static constexpr uint64_t EPOLL_TAG_LMKD    = 2;
static constexpr uint64_t EPOLL_TAG_JOB_BASE = 3;

static constexpr char CRIU[]      = "/data/local/tmp/criu-aarch64";
static constexpr char DUMP_ROOT[] = "/data/misc/hallowd/dump";

// ── globals ───────────────────────────────────────────────────────────────

static int g_pipe_write = -1;
static AActivityManager_ProcessObserver* g_observer = nullptr;

// The single lmkd client connection.
static int g_lmkd_client = -1;

// Processes that have been hallowed and are awaiting restore on app-switch.
static std::unordered_map<pid_t, uid_t> g_hallowed_procs;

struct VictimBoostState {
    SchedPolicy original_policy = SP_DEFAULT;
    bool original_policy_valid = false;
    bool boosted = false;
};

struct HallowJob {
    pid_t pid;
    uid_t uid;
    int oom_score;
    HallowMsg req;
    int client_fd;
    pid_t child;
    int output_fd;
    std::string ddir;
    long rss_before_pages;
    int64_t deadline_ms;
    std::string output;
    bool output_eof;
    bool child_exited;
    int status;
    VictimBoostState boost;
};

// In-flight background hallow CLI jobs keyed by their output pipe fd.
static std::unordered_map<int, HallowJob> g_hallow_jobs;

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

static int64_t now_ms() {
    timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        ALOGE("clock_gettime failed: %s", strerror(errno));
        return 0;
    }
    return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

static int epoll_add_fd(int epfd, int fd, uint64_t data) {
    epoll_event ev{};
    ev.events = EPOLLIN | EPOLLHUP | EPOLLERR;
    ev.data.u64 = data;
    return epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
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

static VictimBoostState boost_victim_for_hallow(pid_t pid, uid_t uid) {
    VictimBoostState state{};

    SchedPolicy policy;
    if (get_sched_policy(pid, &policy) != 0) {
        ALOGW("failed to read sched policy for pid %d before hallow boost: %s",
              pid, strerror(errno));
        return state;
    }

    state.original_policy = policy;
    state.original_policy_valid = true;

    state.boosted = true;
    if (!SetProcessProfiles(uid, pid, {"CPUSET_SP_FOREGROUND", "SCHED_SP_FOREGROUND"})) {
        ALOGW("failed to boost pid %d to foreground for hallow", pid);
        return state;
    }

    ALOGI("boosted pid %d from sched policy %s for hallow",
          pid, get_sched_policy_name(policy));
    return state;
}

static void restore_victim_after_hallow(pid_t pid, uid_t uid, const VictimBoostState& state) {
    if (!state.boosted || !state.original_policy_valid) return;

    const char* cpuset_profile = get_cpuset_policy_profile_name(state.original_policy);
    const char* sched_profile = get_sched_policy_profile_name(state.original_policy);
    if (cpuset_profile == nullptr || sched_profile == nullptr) {
        ALOGW("cannot restore pid %d after hallow: invalid sched policy %d",
              pid, static_cast<int>(state.original_policy));
        return;
    }

    if (!SetProcessProfiles(uid, pid, {cpuset_profile, sched_profile})) {
        ALOGW("failed to restore pid %d after hallow to sched policy %s",
              pid, get_sched_policy_name(state.original_policy));
        return;
    }

    ALOGI("restored pid %d to sched policy %s after hallow",
          pid, get_sched_policy_name(state.original_policy));
}

static bool drain_fd_to_string(int fd, std::string* output, bool* eof) {
    char buffer[4096];
    *eof = false;
    while (true) {
        ssize_t bytes_read = TEMP_FAILURE_RETRY(read(fd, buffer, sizeof(buffer)));
        if (bytes_read > 0) {
            output->append(buffer, bytes_read);
            continue;
        }
        if (bytes_read == 0) {
            *eof = true;
            return true;
        }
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
    if (client_fd < 0 || client_fd != g_lmkd_client) return;

    HallowMsg failure{};
    failure.cmd       = htonl(static_cast<int32_t>(HallowCmd::ACK));
    failure.pid       = req.pid;   // already in network byte order
    failure.uid       = req.uid;
    failure.oom_score = req.oom_score;
    failure.rss_kb    = 0;
    if (send(client_fd, &failure, sizeof(failure), MSG_NOSIGNAL) < 0)
        ALOGE("send hallow failure failed: %s", strerror(errno));
}

static bool reap_hallow_job(HallowJob* job) {
    if (job->child_exited) return true;

    pid_t result = TEMP_FAILURE_RETRY(waitpid(job->child, &job->status, WNOHANG));
    if (result == job->child) {
        job->child_exited = true;
        return true;
    }
    if (result < 0) {
        ALOGE("waitpid for hallow cli failed: %s", strerror(errno));
        return false;
    }
    return true;
}

static void finish_hallow_job(int epfd, int output_fd, bool success) {
    auto it = g_hallow_jobs.find(output_fd);
    if (it == g_hallow_jobs.end()) return;

    HallowJob job = std::move(it->second);
    g_hallow_jobs.erase(it);

    epoll_ctl(epfd, EPOLL_CTL_DEL, output_fd, nullptr);
    close(output_fd);

    restore_victim_after_hallow(job.pid, job.uid, job.boost);

    if (!success) {
        ALOGW("hallow failed for pid=%d, reporting failure to lmkd", job.pid);
        notify_lmkd_hallow_failure(job.client_fd, job.req);
        return;
    }

    if (!WIFEXITED(job.status) || WEXITSTATUS(job.status) != 0) {
        ALOGW("hallow cli failed for pid %d, status %#x", job.pid, job.status);
        save_hallow_output_to_error_log(job.ddir, job.output, job.pid);
        notify_lmkd_hallow_failure(job.client_fd, job.req);
        return;
    }

    long rss_after_pages;
    if (!read_proc_rss_pages(job.pid, &rss_after_pages)) {
        rmrf(job.ddir);
        notify_lmkd_hallow_failure(job.client_fd, job.req);
        return;
    }

    long reclaimed = std::max(job.rss_before_pages - rss_after_pages, 0L);
    int reclaimed_pages = static_cast<int>(std::min(reclaimed, (long)INT_MAX));
    g_hallowed_procs[job.pid] = job.uid;
    ALOGI("hallowed pid=%d reclaimed=%d pages", job.pid, reclaimed_pages);
}

static void fail_hallow_job(int epfd, int output_fd, bool kill_child) {
    auto it = g_hallow_jobs.find(output_fd);
    if (it == g_hallow_jobs.end()) return;

    if (kill_child && !it->second.child_exited) {
        kill(it->second.child, SIGKILL);
        TEMP_FAILURE_RETRY(waitpid(it->second.child, &it->second.status, 0));
        it->second.child_exited = true;
    }
    rmrf(it->second.ddir);
    finish_hallow_job(epfd, output_fd, false);
}

static void maybe_finish_hallow_job(int epfd, int output_fd) {
    auto it = g_hallow_jobs.find(output_fd);
    if (it == g_hallow_jobs.end()) return;

    HallowJob& job = it->second;
    if (!reap_hallow_job(&job)) {
        fail_hallow_job(epfd, output_fd, false);
        return;
    }
    if (job.output_eof && job.child_exited) {
        finish_hallow_job(epfd, output_fd, true);
    }
}

static void handle_hallow_job_event(int epfd, int output_fd) {
    auto it = g_hallow_jobs.find(output_fd);
    if (it == g_hallow_jobs.end()) return;

    bool eof = false;
    if (!drain_fd_to_string(output_fd, &it->second.output, &eof)) {
        fail_hallow_job(epfd, output_fd, true);
        return;
    }
    if (eof) it->second.output_eof = true;

    maybe_finish_hallow_job(epfd, output_fd);
}

static int next_hallow_timeout_ms() {
    if (g_hallow_jobs.empty()) return -1;

    int64_t now = now_ms();
    int64_t earliest = std::numeric_limits<int64_t>::max();
    for (const auto& entry : g_hallow_jobs) {
        earliest = std::min(earliest, entry.second.deadline_ms);
    }
    if (earliest <= now) return 0;
    return static_cast<int>(std::min<int64_t>(earliest - now, INT_MAX));
}

static void expire_hallow_jobs(int epfd) {
    int64_t now = now_ms();
    std::vector<int> timed_out_fds;
    for (const auto& entry : g_hallow_jobs) {
        if (entry.second.deadline_ms <= now) timed_out_fds.push_back(entry.first);
    }

    for (int fd : timed_out_fds) {
        auto it = g_hallow_jobs.find(fd);
        if (it == g_hallow_jobs.end()) continue;
        ALOGW("hallow cli timed out for pid %d", it->second.pid);
        fail_hallow_job(epfd, fd, true);
    }
}

static bool start_hallow_job(int epfd, int client_fd, const HallowMsg& req) {
    pid_t pid     = static_cast<pid_t>(ntohl(req.pid));
    uid_t uid     = static_cast<uid_t>(ntohl(req.uid));
    int oom_score = ntohl(req.oom_score);

    ALOGI("hallow request pid=%d uid=%d oom=%d", pid, uid, oom_score);

    if (g_hallow_jobs.size() >= MAX_HALLOW_JOBS) {
        ALOGW("too many hallow cli jobs, rejecting pid=%d", pid);
        return false;
    }

    long rss_before_pages;
    if (!read_proc_rss_pages(pid, &rss_before_pages)) {
        return false;
    }

    std::string ddir = dump_dir_for(pid);
    if (!mkdirs(ddir, 0755)) {
        ALOGE("mkdirs %s failed: %s", ddir.c_str(), strerror(errno));
        return false;
    }

    int output_pipe[2];
    if (pipe2(output_pipe, O_CLOEXEC) != 0) {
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

    VictimBoostState boost = boost_victim_for_hallow(pid, uid);

    pid_t child = fork();
    if (child < 0) {
        ALOGE("fork for hallow cli failed: %s", strerror(errno));
        restore_victim_after_hallow(pid, uid, boost);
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

    if (epoll_add_fd(epfd, output_pipe[0],
                     EPOLL_TAG_JOB_BASE + static_cast<uint64_t>(output_pipe[0])) != 0) {
        ALOGE("epoll_ctl for hallow cli output failed: %s", strerror(errno));
        kill(child, SIGKILL);
        int status;
        TEMP_FAILURE_RETRY(waitpid(child, &status, 0));
        restore_victim_after_hallow(pid, uid, boost);
        close(output_pipe[0]);
        rmrf(ddir);
        return false;
    }

    HallowJob job{};
    job.pid = pid;
    job.uid = uid;
    job.oom_score = oom_score;
    job.req = req;
    job.client_fd = client_fd;
    job.child = child;
    job.output_fd = output_pipe[0];
    job.ddir = std::move(ddir);
    job.rss_before_pages = rss_before_pages;
    job.deadline_ms = now_ms() + HALLOW_CLI_TIMEOUT_MS;
    job.boost = boost;
    g_hallow_jobs.emplace(output_pipe[0], std::move(job));
    ALOGI("started hallow cli pid=%d child=%d active_jobs=%zu",
          pid, child, g_hallow_jobs.size());
    return true;
}

static void handle_hallow_request(int epfd, int client_fd, const HallowMsg& req) {
    if (!start_hallow_job(epfd, client_fd, req)) {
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

    epoll_add_fd(epfd, pipe_fds[0], EPOLL_TAG_PIPE);
    epoll_add_fd(epfd, server_fd, EPOLL_TAG_SERVER);

    // Start binder thread pool so system_server can deliver callbacks to us.
    ABinderProcess_startThreadPool();

    // Register the ProcessObserver — callbacks will write into the pipe.
    init_observer();

    ALOGI("entering event loop");
    std::array<epoll_event, MAX_EPOLL_EVENTS> events;

    while (true) {
        int n = epoll_wait(epfd, events.data(), MAX_EPOLL_EVENTS, next_hallow_timeout_ms());
        if (n < 0) {
            if (errno == EINTR) continue;
            ALOGE("epoll_wait: %s", strerror(errno));
            break;
        }
        if (n == 0) {
            expire_hallow_jobs(epfd);
            continue;
        }

        for (int i = 0; i < n; i++) {
            uint64_t tag = events[i].data.u64;

            if (tag == EPOLL_TAG_PIPE) {
                // Wakeup pipe — app switch event from binder thread.
                PipeEvent ev{};
                ssize_t r = read(pipe_fds[0], &ev, sizeof(ev));
                if (r == sizeof(ev) && ev.kind == EventKind::APP_SWITCH)
                    handle_app_switch(ev.pid, ev.uid);

            } else if (tag == EPOLL_TAG_SERVER) {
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
                epoll_add_fd(epfd, client, EPOLL_TAG_LMKD);
                ALOGI("lmkd connected");

            } else if (tag == EPOLL_TAG_LMKD) {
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
                    handle_hallow_request(epfd, g_lmkd_client, req);
                }
            } else if (tag >= EPOLL_TAG_JOB_BASE) {
                handle_hallow_job_event(epfd, static_cast<int>(tag - EPOLL_TAG_JOB_BASE));
            }
        }
        expire_hallow_jobs(epfd);
    }

    AActivityManager_destroyProcessObserver(g_observer);
    return 0;
}
