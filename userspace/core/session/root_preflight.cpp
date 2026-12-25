#include "session/root_preflight.hpp"

#include <cstdio>
#include <cstring>
#include <string>

namespace lsprivilege::session {
    namespace {
        std::string trim_line(std::string text) noexcept {
            while (!text.empty() &&
                   (text.back() == '\n' || text.back() == '\r' ||
                    text.back() == ' ' || text.back() == '\t')) {
                text.pop_back();
            }
            return text;
        }

        /* App-recorded root marker, scoped to the current kernel boot_id. */
        bool root_marker_valid(std::string_view home_dir) noexcept {
            if (home_dir.empty()) return false;
            FILE *boot_file = fopen("/proc/sys/kernel/random/boot_id", "r");
            if (boot_file == nullptr) return false;
            char boot_buf[128] = {};
            const bool have_boot = fgets(boot_buf, sizeof(boot_buf), boot_file) != nullptr;
            fclose(boot_file);
            if (!have_boot) return false;
            const std::string boot_id = trim_line(boot_buf);
            if (boot_id.empty()) return false;

            std::string marker(home_dir);
            marker += "/.lsprivilege_root_owned";
            FILE *marker_file = fopen(marker.c_str(), "r");
            if (marker_file == nullptr) return false;
            char marker_buf[128] = {};
            const bool have_marker = fgets(marker_buf, sizeof(marker_buf), marker_file) != nullptr;
            fclose(marker_file);
            if (!have_marker) return false;
            return trim_line(marker_buf) == boot_id;
        }

        /* KernelSU module presence is also a root indicator. */
        bool ksu_module_loaded() noexcept {
            FILE *modules = fopen("/proc/modules", "r");
            if (modules == nullptr) return false;
            char line[512];
            bool loaded = false;
            while (fgets(line, sizeof(line), modules) != nullptr) {
                if (strncmp(line, "kernelsu ", 9) == 0) {
                    loaded = true;
                    break;
                }
            }
            fclose(modules);
            return loaded;
        }

    } // namespace

    bool should_skip_rooted_attack(
        bool force_attack, std::string_view home_dir) noexcept {
        return !force_attack &&
               (root_marker_valid(home_dir) || ksu_module_loaded());
    }
} // namespace lsprivilege::session
