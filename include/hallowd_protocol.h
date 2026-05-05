#pragma once
#include <stdint.h>

enum class HallowCmd : int32_t {
    HALLOW  = 0,  // lmkd -> hallowd: hallow this process
    ACK     = 1,  // hallowd -> lmkd: hallow failed; rss_kb is 0
    RESTORE = 2,  // hallowd -> lmkd: process was restored on app switch
};

struct HallowMsg {
    int32_t cmd;        // HallowCmd, network byte order
    int32_t pid;
    int32_t uid;
    int32_t oom_score;
    int32_t rss_kb;     // HALLOW: process rss; ACK/RESTORE: 0
};
