#include <liblmkd_utils.h>

#include <android/content/pm/IPackageManagerNative.h>
#include <binder/IServiceManager.h>
#include <binder/Status.h>

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include <string>
#include <utils/String16.h>

// Look up the UID for a package name through PackageManager.
// Returns the UID on success, or (uid_t)-1 on failure.
static uid_t uid_from_package(const std::string& pkg, int32_t user_id) {
    android::sp<android::IServiceManager> sm = android::defaultServiceManager();
    if (sm == nullptr) {
        fprintf(stderr, "error: cannot access service manager\n");
        return (uid_t)-1;
    }

    android::sp<android::IBinder> binder = sm->waitForService(android::String16("package_native"));
    if (binder == nullptr) {
        fprintf(stderr, "error: cannot find package_native service\n");
        return (uid_t)-1;
    }

    android::sp<android::content::pm::IPackageManagerNative> pm =
            android::interface_cast<android::content::pm::IPackageManagerNative>(binder);
    if (pm == nullptr) {
        fprintf(stderr, "error: cannot access native PackageManager\n");
        return (uid_t)-1;
    }

    int32_t uid = -1;
    android::binder::Status status = pm->getPackageUid(pkg, /*flags=*/0, user_id, &uid);
    if (!status.isOk()) {
        fprintf(stderr, "error: PackageManager lookup failed for package '%s' user %d: %s\n",
                pkg.c_str(), user_id, status.toString8().c_str());
        return (uid_t)-1;
    }
    if (uid < 0) {
        fprintf(stderr, "error: package '%s' not found for user %d\n", pkg.c_str(), user_id);
        return (uid_t)-1;
    }
    return static_cast<uid_t>(uid);
}

// Parse arg as a UID if it's all digits, else look it up as a package name.
static uid_t resolve_uid(const char* arg, int32_t user_id) {
    bool all_digits = true;
    for (const char* p = arg; *p; p++) {
        if (!isdigit(static_cast<unsigned char>(*p))) { all_digits = false; break; }
    }

    if (all_digits) {
        char* endp;
        long uid = strtol(arg, &endp, 10);
        if (*endp != '\0' || uid < 0) {
            fprintf(stderr, "error: invalid UID '%s'\n", arg);
            return (uid_t)-1;
        }
        return static_cast<uid_t>(uid);
    }

    return uid_from_package(arg, user_id);
}

static bool parse_user_id(const char* arg, int32_t* user_id) {
    if (*arg == '\0') return false;
    for (const char* p = arg; *p; p++) {
        if (!isdigit(static_cast<unsigned char>(*p))) return false;
    }

    char* endp;
    long parsed = strtol(arg, &endp, 10);
    if (*endp != '\0' || parsed < 0 || parsed > INT32_MAX) return false;

    *user_id = static_cast<int32_t>(parsed);
    return true;
}

static void usage(const char* prog) {
    fprintf(stderr,
            "Usage: %s add <package-name|uid>\n"
            "       %s remove <package-name|uid>\n"
            "       %s --user <user-id> add <package-name|uid>\n"
            "       %s --user <user-id> remove <package-name|uid>\n"
            "\n"
            "  add     Register a UID in lmkd's hollow whitelist\n"
            "  remove  Unregister a UID from lmkd's hollow whitelist\n"
            "\n"
            "  --user <user-id>  Android user to use for package-name lookup (default: 0)\n"
            "  <package-name>    Android package name (looked up through PackageManager)\n"
            "  <uid>           Numeric UID\n",
            prog, prog, prog, prog);
}

int main(int argc, char* argv[]) {
    int argi = 1;
    int32_t user_id = 0;
    if (argc >= 3 && strcmp(argv[argi], "--user") == 0) {
        if (!parse_user_id(argv[argi + 1], &user_id)) {
            fprintf(stderr, "error: invalid user id '%s'\n", argv[argi + 1]);
            usage(argv[0]);
            return 1;
        }
        argi += 2;
    }

    if (argc - argi != 2) {
        usage(argv[0]);
        return 1;
    }

    const char* cmd = argv[argi];
    bool is_add;
    if (strcmp(cmd, "add") == 0) {
        is_add = true;
    } else if (strcmp(cmd, "remove") == 0) {
        is_add = false;
    } else {
        fprintf(stderr, "error: unknown command '%s'\n", cmd);
        usage(argv[0]);
        return 1;
    }

    uid_t uid = resolve_uid(argv[argi + 1], user_id);
    if (uid == (uid_t)-1) return 1;

    int sock = lmkd_connect();
    if (sock < 0) {
        perror("error: lmkd_connect");
        return 1;
    }

    int ret;
    if (is_add) {
        ret = lmkd_set_hollow_whitelist(sock, uid);
        if (ret == 0)
            printf("Added uid %u to hollow whitelist\n", uid);
        else
            perror("error: lmkd_set_hollow_whitelist");
    } else {
        ret = lmkd_rm_hollow_whitelist(sock, uid);
        if (ret == 0)
            printf("Removed uid %u from hollow whitelist\n", uid);
        else
            perror("error: lmkd_rm_hollow_whitelist");
    }

    close(sock);
    return ret == 0 ? 0 : 1;
}
