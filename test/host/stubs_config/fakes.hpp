#pragma once
// What components/core/config.cpp needs of the chip, for test_config.cpp: an NVS in memory.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#define CONFIG_SINKHOLE_HOSTNAME "adblock"
#define CONFIG_SINKHOLE_AP_PASSWORD "ap-pass"
#define CONFIG_SINKHOLE_ADMIN_USER "admin"
#define CONFIG_SINKHOLE_ADMIN_PASSWORD "test"
#define CONFIG_SINKHOLE_BLOCKLIST_URL "https://example.com/list.bin"
#define CONFIG_SINKHOLE_BLOCKLIST_UPDATE_HOURS 24
#define CONFIG_SINKHOLE_FW_MANIFEST_URL ""

using esp_err_t = int;
constexpr esp_err_t ESP_OK = 0, ESP_FAIL = -1, ESP_ERR_NVS_NOT_FOUND = 0x1102, ESP_ERR_NVS_INVALID_LENGTH = 0x110c,
                    ESP_ERR_NVS_NO_FREE_PAGES = 0x110d, ESP_ERR_NVS_NEW_VERSION_FOUND = 0x1110, ESP_ERR_NO_MEM = 0x101;
#define ESP_ERROR_CHECK(x) (void)(x)
inline const char* esp_err_to_name(esp_err_t) { return ""; }
inline void fakeLog(...) {}
#define ESP_LOGI(...) fakeLog(__VA_ARGS__)
#define ESP_LOGW(...) fakeLog(__VA_ARGS__)
#define ESP_LOGE(...) fakeLog(__VA_ARGS__)

namespace fake {
inline std::map<std::string, std::vector<uint8_t>> nvs;
}  // namespace fake

inline void esp_fill_random(void* p, size_t n) { memset(p, 7, n); }
inline int64_t esp_timer_get_time() { return 0; }

using nvs_handle_t = int;
enum { NVS_READONLY, NVS_READWRITE };
inline esp_err_t nvs_flash_init() { return ESP_OK; }
inline esp_err_t nvs_flash_erase() { fake::nvs.clear(); return ESP_OK; }
inline esp_err_t nvs_open(const char*, int mode, nvs_handle_t*) { return mode == NVS_READONLY && fake::nvs.empty() ? ESP_ERR_NVS_NOT_FOUND : ESP_OK; }
inline void nvs_close(nvs_handle_t) {}
inline esp_err_t nvs_commit(nvs_handle_t) { return ESP_OK; }
inline esp_err_t nvs_get_blob(nvs_handle_t, const char* key, void* out, size_t* n)
{
    const auto it = fake::nvs.find(key);
    if (it == fake::nvs.end()) return ESP_ERR_NVS_NOT_FOUND;
    const size_t room = *n;
    *n = it->second.size();
    if (!out) return ESP_OK;
    if (room < *n) return ESP_ERR_NVS_INVALID_LENGTH;
    memcpy(out, it->second.data(), *n);
    return ESP_OK;
}
inline esp_err_t nvs_set_blob(nvs_handle_t, const char* key, const void* p, size_t n)
{
    const auto* b = static_cast<const uint8_t*>(p);
    fake::nvs[key].assign(b, b + n);
    return ESP_OK;
}
inline esp_err_t nvs_erase_key(nvs_handle_t, const char* key) { return fake::nvs.erase(key) ? ESP_OK : ESP_ERR_NVS_NOT_FOUND; }
inline esp_err_t nvs_get_u8(nvs_handle_t, const char*, uint8_t*) { return ESP_ERR_NVS_NOT_FOUND; }
inline esp_err_t nvs_set_u8(nvs_handle_t, const char*, uint8_t) { return ESP_OK; }

// Addresses and password hashing are not what is tested here.
struct in_addr { uint32_t s_addr; };
inline int inet_aton(const char*, in_addr*) { return 0; }
inline void inet_ntoa_r(in_addr, char* out, int) { out[0] = 0; }
using psa_status_t = int;
struct psa_key_derivation_operation_t { int x; };
#define PSA_KEY_DERIVATION_OPERATION_INIT {0}
enum { PSA_SUCCESS, PSA_ALG_SHA_256, PSA_KEY_DERIVATION_INPUT_COST, PSA_KEY_DERIVATION_INPUT_SALT, PSA_KEY_DERIVATION_INPUT_PASSWORD };
#define PSA_ALG_PBKDF2_HMAC(x) (x)
inline int psa_crypto_init() { return 0; }
inline int psa_key_derivation_setup(psa_key_derivation_operation_t*, int) { return 0; }
inline int psa_key_derivation_input_integer(psa_key_derivation_operation_t*, int, uint64_t) { return 0; }
inline int psa_key_derivation_input_bytes(psa_key_derivation_operation_t*, int, const uint8_t*, size_t) { return 0; }
inline int psa_key_derivation_output_bytes(psa_key_derivation_operation_t*, uint8_t* p, size_t n) { memset(p, 1, n); return 0; }
inline int psa_key_derivation_abort(psa_key_derivation_operation_t*) { return 0; }

namespace sinkhole {
struct Mutex {};
struct LockGuard { explicit LockGuard(Mutex&) {} };
}  // namespace sinkhole
