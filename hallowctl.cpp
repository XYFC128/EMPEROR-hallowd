#include <liblmkd_utils.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include <fstream>
#include <string>

// Look up the userId for a package name in /data/system/packages.xml.
// Returns the UID on success, or (uid_t)-1 on failure.
static uid_t uid_from_package(const std::string& pkg) {
    std::ifstream f("/data/system/packages.xml");
    if (!f) {
        fprintf(stderr, "error: cannot open /data/system/packages.xml\n");
        return (uid_t)-1;
    }

    // Search for a <package name="<pkg>" ...> entry and extract userId="<uid>".
    std::string needle = "name=\"" + pkg + "\"";
    std::string line;
    while (std::getline(f, line)) {
        if (line.find(needle) == std::string::npos) continue;

        // Found the package line. Extract userId="<uid>".
        const char* user_id_attr = "userId=\"";
        size_t pos = line.find(user_id_attr);
        if (pos == std::string::npos) {
            fprintf(stderr, "error: package '%s' found but no userId attribute\n", pkg.c_str());
            return (uid_t)-1;
        }
        pos += strlen(user_id_attr);
        size_t end = line.find('"', pos);
        if (end == std::string::npos) return (uid_t)-1;

        std::string uid_str = line.substr(pos, end - pos);
        char* endp;
        long uid = strtol(uid_str.c_str(), &endp, 10);
        if (*endp != '\0' || uid < 0) {
            fprintf(stderr, "error: invalid userId '%s' for package '%s'\n",
                    uid_str.c_str(), pkg.c_str());
            return (uid_t)-1;
        }
        return static_cast<uid_t>(uid);
    }

    fprintf(stderr, "error: package '%s' not found in packages.xml\n", pkg.c_str());
    return (uid_t)-1;
}

// Parse arg as a UID if it's all digits, else look it up as a package name.
static uid_t resolve_uid(const char* arg) {
    bool all_digits = true;
    for (const char* p = arg; *p; p++) {
        if (!isdigit(*p)) { all_digits = false; break; }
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

    return uid_from_package(arg);
}

static void usage(const char* prog) {
    fprintf(stderr,
            "Usage: %s add <package-name|uid>\n"
            "       %s remove <package-name|uid>\n"
            "\n"
            "  add     Register a UID in lmkd's hollow whitelist\n"
            "  remove  Unregister a UID from lmkd's hollow whitelist\n"
            "\n"
            "  <package-name>  Android package name (looked up in packages.xml)\n"
            "  <uid>           Numeric UID\n",
            prog, prog);
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        usage(argv[0]);
        return 1;
    }

    const char* cmd = argv[1];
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

    uid_t uid = resolve_uid(argv[2]);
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
