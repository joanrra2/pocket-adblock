#pragma once
// Popular apps and sites that can be blocked with one click (Filters → Block
// services), for every device or for one. Each service is the domains its app
// and website need; subdomains match too. Header-only, so the host tests cover
// it; the table lives in flash.

#include <array>
#include <cstddef>
#include <cstdint>

#include "sinkhole/bypass_guard.hpp"

namespace sinkhole::services {

inline constexpr size_t kMaxDomains = 12;

struct Service {
    const char* id;    // stable: the web UI and backups refer to the bit, the id names it
    const char* name;  // shown in the web UI
    std::array<const char*, kMaxDomains> domains;  // unused slots: nullptr
};

// The bit of a service is its index: only ever append, never reorder or remove.
inline constexpr std::array<Service, 18> kServices{{
    {"tiktok", "TikTok",
     {"tiktok.com", "tiktokv.com", "tiktokv.us", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokw.us", "byteoversea.com",
      "ibytedtos.com", "ibyteimg.com", "ttwstatic.com", "musical.ly"}},
    {"instagram", "Instagram", {"instagram.com", "cdninstagram.com", "ig.me", "instagr.am"}},
    {"facebook", "Facebook", {"facebook.com", "facebook.net", "fb.com", "fb.me", "fbcdn.net", "fbsbx.com", "messenger.com"}},
    {"snapchat", "Snapchat", {"snapchat.com", "snap.com", "sc-cdn.net", "sc-static.net", "snapkit.co", "snapads.com"}},
    {"x", "X (Twitter)", {"x.com", "twitter.com", "twimg.com", "t.co"}},
    {"reddit", "Reddit", {"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"}},
    {"youtube", "YouTube",
     {"youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com", "youtubei.googleapis.com",
      "youtube.googleapis.com"}},
    {"twitch", "Twitch", {"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net"}},
    {"discord", "Discord", {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"}},
    {"netflix", "Netflix", {"netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"}},
    {"roblox", "Roblox", {"roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"}},
    {"fortnite", "Fortnite / Epic Games",
     {"fortnite.com", "epicgames.com", "epicgames.dev", "epicgamescdn.com", "unrealtournament.com"}},
    {"minecraft", "Minecraft", {"minecraft.net", "mojang.com", "minecraftservices.com"}},
    {"steam", "Steam",
     {"steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamserver.net",
      "steamgames.com", "steamusercontent.com"}},
    {"whatsapp", "WhatsApp", {"whatsapp.com", "whatsapp.net", "wa.me"}},
    {"telegram", "Telegram", {"telegram.org", "telegram.me", "t.me", "telesco.pe", "tdesktop.com"}},
    {"pinterest", "Pinterest", {"pinterest.com", "pinimg.com", "pin.it"}},
    {"kick", "Kick", {"kick.com", "kick.cloud"}},
}};
static_assert(kServices.size() <= 32, "one bit each in a uint32_t");

inline constexpr uint32_t kAll = (1u << kServices.size()) - 1;

// Which service in mask (if any) the name belongs to; -1 for none.
// name: lower-case, no trailing dot (as parsed by dns::parseQuery).
inline int match(const char* name, size_t len, uint32_t mask)
{
    for (size_t i = 0; i < kServices.size() && mask; i++) {
        if (((mask >> i) & 1) == 0) continue;
        for (const char* d : kServices[i].domains)
            if (d && guard::matches(name, len, d)) return static_cast<int>(i);
    }
    return -1;
}

}  // namespace sinkhole::services
