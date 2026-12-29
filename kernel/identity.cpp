// SPDX-License-Identifier: GPL-3.0-or-later

#include "identity.h"

#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>

#include "path.h"

namespace idroid::identity {
namespace {

Identity g_id;
char g_root_machine[32] = "iPhone14,7";
bool g_loaded = false;
Smbios g_smbios;
bool g_smbios_loaded = false;
char g_serial_override[64] = {};
bool g_model_overridden = false;
unsigned g_scale = 3;

void fill_random(void* buf, size_t len) {
  auto* p = static_cast<uint8_t*>(buf);
  size_t done = 0;
  while (done < len) {
    ssize_t r = getrandom(p + done, len - done, 0);
    if (r > 0) {
      done += static_cast<size_t>(r);
    } else {
      int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
      if (fd >= 0) {
        ssize_t n = read(fd, p + done, len - done);
        close(fd);
        if (n > 0) { done += static_cast<size_t>(n); continue; }
      }
      for (; done < len; ++done) p[done] = static_cast<uint8_t>(done * 73u + 0x5au);
    }
  }
}

void format_uuid(const uint8_t b[16], char out[40]) {
  snprintf(out, 40,
           "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
           b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

bool parse_uuid(const char* s, uint8_t out[16]) {
  unsigned v[16];
  if (sscanf(s, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7],
             &v[8], &v[9], &v[10], &v[11], &v[12], &v[13], &v[14], &v[15]) != 16)
    return false;
  for (int i = 0; i < 16; ++i) out[i] = static_cast<uint8_t>(v[i]);
  return true;
}

bool parse_mac(const char* s, uint8_t out[6]) {
  unsigned v[6];
  if (sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
    return false;
  for (int i = 0; i < 6; ++i) out[i] = static_cast<uint8_t>(v[i]);
  return true;
}

void make_uuid_v4(uint8_t out[16], char str[40]) {
  fill_random(out, 16);
  out[6] = static_cast<uint8_t>((out[6] & 0x0fu) | 0x40u);  // version 4
  out[8] = static_cast<uint8_t>((out[8] & 0x3fu) | 0x80u);  // RFC 4122 variant
  format_uuid(out, str);
}

void generate_smbios(Smbios& s) {
  const Identity& id = get();
  // Apple serial alphabet (excludes A, B, E, I, O, U) used by 12-char Apple serials.
  static constexpr char kAlpha[] = "0123456789CDFGHJKLMNPQRSTVWXYZ";
  static constexpr size_t kAlphaLen = sizeof(kAlpha) - 1;
  uint8_t rnd[32];
  fill_random(rnd, sizeof rnd);

  const char* plant = "F2L";
  const char* model_suffix = "0D27";
  const char* board_suffix = "0D27";
  const char* model_num = "MPUX3";
  const char* reg_model = "A2649";
  if (strcmp(id.machine, "iPhone19,4") == 0) {
    plant = "F2L";
    model_suffix = "V68A";
    board_suffix = "V68A";
    model_num = "MY8X3";
    reg_model = "A3295";
  } else if (strcmp(id.machine, "iPad14,5") == 0 || strcmp(id.machine, "iPad14,6") == 0) {
    plant = "DMQ";
    model_suffix = "J620";
    board_suffix = "J620";
    model_num = "MNXP3";
    reg_model = "A2436";
  } else if (strcmp(id.machine, "iPad14,3") == 0 || strcmp(id.machine, "iPad14,4") == 0) {
    plant = "DMQ";
    model_suffix = "J617";
    board_suffix = "J617";
    model_num = "MNXD3";
    reg_model = "A2759";
  } else if (strncmp(id.machine, "iPad", 4) == 0) {
    plant = "DMQ";
    model_suffix = "0J31";
    board_suffix = "0J31";
    model_num = "MK7M3";
    reg_model = "A2567";
  } else if (strncmp(id.machine, "Watch", 5) == 0) {
    plant = "G99";
    model_suffix = "W701";
    board_suffix = "W701";
    model_num = "MR8W3";
    reg_model = "A2978";
  } else if (strncmp(id.machine, "Mac", 3) == 0) {
    plant = "C02";
    model_suffix = "M13G";
    board_suffix = "J313";
    model_num = "MGN63";
    reg_model = "A2337";
  }

  // 12-char serial: PPP + YW + UUU + CCCC
  static constexpr char kYear[] = "HJKLMNPQRT";
  static constexpr char kWeek[] = "123456789CDFGHJKLMNPQRSTVWXYZ";
  char ser[13];
  memcpy(ser, plant, 3);
  ser[3] = kYear[rnd[0] % (sizeof(kYear) - 1)];
  ser[4] = kWeek[rnd[1] % (sizeof(kWeek) - 1)];
  ser[5] = kAlpha[rnd[2] % kAlphaLen];
  ser[6] = kAlpha[rnd[3] % kAlphaLen];
  ser[7] = kAlpha[rnd[4] % kAlphaLen];
  memcpy(ser + 8, model_suffix, 4);
  ser[12] = 0;
  snprintf(s.serial, sizeof s.serial, "%s", ser);

  // 17-char MLB: PPP + YWW + 00 + UUUUU + BBBB
  char mlb[18];
  memcpy(mlb, plant, 3);
  mlb[3] = static_cast<char>('2' + (rnd[5] % 4));
  unsigned wk = 1 + (rnd[6] % 52);
  mlb[4] = static_cast<char>('0' + (wk / 10));
  mlb[5] = static_cast<char>('0' + (wk % 10));
  mlb[6] = '0';
  mlb[7] = '0';
  for (int i = 0; i < 5; ++i) mlb[8 + i] = kAlpha[rnd[7 + i] % kAlphaLen];
  memcpy(mlb + 13, board_suffix, 4);
  mlb[17] = 0;
  snprintf(s.mlb, sizeof s.mlb, "%s", mlb);

  make_uuid_v4(s.uuid_bytes, s.uuid_str);

  // Unique 56-bit non-zero ECID so MobileGestalt's UniqueDeviceID is unique per device.
  uint64_t ecid = 0;
  memcpy(&ecid, rnd + 12, 8);
  ecid = (ecid & 0x00FFFFFFFFFFFFFFull) | 0x0001000000000001ull;
  s.ecid = ecid;

  // Apple OUI (F0:18:98, globally administered unicast) + 3 random bytes.
  s.mac_wifi[0] = 0xF0;
  s.mac_wifi[1] = 0x18;
  s.mac_wifi[2] = 0x98;
  s.mac_wifi[3] = rnd[20];
  s.mac_wifi[4] = rnd[21];
  s.mac_wifi[5] = static_cast<uint8_t>(rnd[22] & 0xFCu);  // reserve +1 (bt) and +2 (eth)
  memcpy(s.mac_bt, s.mac_wifi, 6);
  s.mac_bt[5] = static_cast<uint8_t>(s.mac_wifi[5] + 1);
  memcpy(s.mac_eth, s.mac_wifi, 6);
  s.mac_eth[5] = static_cast<uint8_t>(s.mac_wifi[5] + 2);

  snprintf(s.model_number, sizeof s.model_number, "%s", model_num);
  snprintf(s.regulatory_model, sizeof s.regulatory_model, "%s", reg_model);
  snprintf(s.region_info, sizeof s.region_info, "LL/A");
}

void save_smbios(const char* host_path, const Smbios& s) {
  char dir[path::kMax];
  snprintf(dir, sizeof dir, "%s", host_path);
  if (char* sl = strrchr(dir, '/')) {
    *sl = 0;
    mkdir(dir, 0755);
  }
  char tmp[path::kMax + 16];
  snprintf(tmp, sizeof tmp, "%s.tmp", host_path);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) return;
  char buf[512];
  int n = snprintf(buf, sizeof buf,
                   "serial=%s\n"
                   "mlb=%s\n"
                   "uuid=%s\n"
                   "ecid=0x%016llx\n"
                   "mac=%02X:%02X:%02X:%02X:%02X:%02X\n"
                   "model_number=%s\n"
                   "regulatory_model=%s\n"
                   "region_info=%s\n",
                   s.serial, s.mlb, s.uuid_str, (unsigned long long)s.ecid,
                   s.mac_wifi[0], s.mac_wifi[1], s.mac_wifi[2],
                   s.mac_wifi[3], s.mac_wifi[4], s.mac_wifi[5],
                   s.model_number, s.regulatory_model, s.region_info);
  if (n > 0) {
    ssize_t wr = write(fd, buf, static_cast<size_t>(n));
    (void)wr;
  }
  fchmod(fd, 0644);
  close(fd);
  rename(tmp, host_path);
}

void load_smbios_file(const char* host_path, Smbios& s) {
  int fd = open(host_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return;
  char buf[1024];
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return;
  buf[n] = 0;
  for (char* line = buf; line && *line;) {
    char* nl = strchr(line, '\n');
    if (nl) *nl = 0;
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == ' ')) line[--len] = 0;
    if (char* eq = strchr(line, '=')) {
      *eq = 0;
      const char* k = line;
      const char* v = eq + 1;
      if (!strcmp(k, "serial") && *v) snprintf(s.serial, sizeof s.serial, "%s", v);
      else if (!strcmp(k, "mlb") && *v) snprintf(s.mlb, sizeof s.mlb, "%s", v);
      else if (!strcmp(k, "uuid") && *v) {
        uint8_t ub[16];
        if (parse_uuid(v, ub)) {
          memcpy(s.uuid_bytes, ub, 16);
          format_uuid(ub, s.uuid_str);
        }
      } else if (!strcmp(k, "ecid") && *v) {
        uint64_t val = strtoull(v, nullptr, 0);
        if (val) s.ecid = val;
      } else if (!strcmp(k, "mac") && *v) {
        uint8_t mb[6];
        if (parse_mac(v, mb)) {
          memcpy(s.mac_wifi, mb, 6);
          memcpy(s.mac_bt, mb, 6);
          s.mac_bt[5] = static_cast<uint8_t>(mb[5] + 1);
          memcpy(s.mac_eth, mb, 6);
          s.mac_eth[5] = static_cast<uint8_t>(mb[5] + 2);
        }
      } else if (!strcmp(k, "model_number") && *v) snprintf(s.model_number, sizeof s.model_number, "%s", v);
      else if (!strcmp(k, "regulatory_model") && *v) snprintf(s.regulatory_model, sizeof s.regulatory_model, "%s", v);
      else if (!strcmp(k, "region_info") && *v) snprintf(s.region_info, sizeof s.region_info, "%s", v);
    }
    line = nl ? nl + 1 : nullptr;
  }
}

void set(char* dst, size_t cap, const char* v) { snprintf(dst, cap, "%s", v); }

void apply(const char* k, const char* v) {
  if (!*v) return;
  if (!strcmp(k, "machine")) {
    set(g_id.machine, sizeof g_id.machine, v);
    set(g_root_machine, sizeof g_root_machine, v);
  }
  else if (!strcmp(k, "board")) set(g_id.board, sizeof g_id.board, v);
  else if (!strcmp(k, "target_type")) set(g_id.target_type, sizeof g_id.target_type, v);
  else if (!strcmp(k, "hostname")) set(g_id.hostname, sizeof g_id.hostname, v);
  else if (!strcmp(k, "os_build")) set(g_id.os_build, sizeof g_id.os_build, v);
  else if (!strcmp(k, "os_version")) set(g_id.os_version, sizeof g_id.os_version, v);
  else if (!strcmp(k, "kern_version")) set(g_id.kern_version, sizeof g_id.kern_version, v);
  else if (!strcmp(k, "panel_width")) g_id.panel_width = static_cast<uint32_t>(atoi(v));
  else if (!strcmp(k, "panel_height")) g_id.panel_height = static_cast<uint32_t>(atoi(v));
  else if (!strcmp(k, "panel_ppi")) g_id.panel_ppi = static_cast<uint32_t>(atoi(v));
  else if (!strcmp(k, "cpu_subtype")) g_id.cpu_subtype = static_cast<uint32_t>(atoi(v));
  else if (!strcmp(k, "boot_args")) set(g_id.boot_args, sizeof g_id.boot_args, v);
}

}  // namespace

const Identity& get() {
  if (g_loaded) return g_id;
  g_loaded = true;
  char hp[path::kMax];
  if (path::resolve("/System/Library/Caches/idroid/identity", true, hp) != 0) return g_id;
  int fd = open(hp, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return g_id;
  char buf[2048];
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return g_id;
  buf[n] = 0;
  for (char* line = buf; line && *line;) {
    char* nl = strchr(line, '\n');
    if (nl) *nl = 0;
    if (char* eq = strchr(line, '=')) {
      *eq = 0;
      apply(line, eq + 1);
    }
    line = nl ? nl + 1 : nullptr;
  }
  if (strcmp(g_root_machine, "iPhone19,4") == 0 && g_id.cpu_subtype == 2) {
    g_id.cpu_subtype = 12;
  }
  if (!g_id.panel_width || !g_id.panel_height || !g_id.panel_ppi) {
    Identity phone;
    g_id.panel_width = phone.panel_width, g_id.panel_height = phone.panel_height, g_id.panel_ppi = phone.panel_ppi;
  }
  return g_id;
}

unsigned display_scale() { return vision() ? 2 : g_scale; }

bool configure_device_model(const char* model) {
  if (!model || !ios()) return false;
  const char* prefix = nullptr;
  if (!strncmp(model, "iPhone", 6)) prefix = "iPhone";
  else if (!strncmp(model, "iPad", 4)) prefix = "iPad";
  else if (!strncmp(model, "iPod", 4)) prefix = "iPod";
  else return false;
  const char* rest = model + strlen(prefix);
  unsigned major = 0, minor = 0;
  if (sscanf(rest, "%2u,%2u", &major, &minor) != 2) return false;
  if (major < 1 || major > 99 || minor < 1 || minor > 99) return false;
  char canon[32];
  snprintf(canon, sizeof canon, "%s%u,%u", prefix, major, minor);
  if (strcmp(model, canon) != 0) return false;
  set(g_id.machine, sizeof g_id.machine, canon);
  g_model_overridden = true;
  return true;
}

bool model_overridden() { return g_model_overridden; }

bool sync_mobilegestalt_mode(const char* root, unsigned width, unsigned height, bool dynamic_island) {
  if (!root || !ios()) return false;
  std::string d(root);
  while (d.size() > 1 && d.back() == '/') d.pop_back();
  size_t slash = d.find_last_of('/');
  if (slash != std::string::npos) d.resize(slash ? slash : 1);
  else d = ".";
  const std::string marker = (d == "/" ? "" : d) + "/display-mode";
  const std::string cache = std::string(root) +
      "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache"
      "/Library/Caches/com.apple.MobileGestalt.plist";

  char last[96] = {};
  bool had_marker = false;
  if (FILE* f = fopen(marker.c_str(), "r")) {
    had_marker = true;
    if (!fgets(last, sizeof last, f)) last[0] = 0;
    fclose(f);
  }

  // Ordinary iPad boots have no display-mode marker: leave their cache untouched unless an
  // override is active or an earlier override marker must be cleared.
  if (!phone() && !model_overridden()) {
    if (!had_marker) return false;
    if (unlink(cache.c_str()) == 0 || errno == ENOENT) {
      unlink(marker.c_str());
      return true;
    }
    return false;
  }

  char mode[96];
  if (!model_overridden()) {
    snprintf(mode, sizeof mode, "%ux%u@%u%s\n", width, height, display_scale(),
             dynamic_island ? " island" : "");
  } else {
    snprintf(mode, sizeof mode, "%ux%u@%u%s|%s|v2\n", width, height, display_scale(),
             dynamic_island ? " island" : "", get().machine);
  }
  if (!had_marker || strcmp(last, mode) != 0) {
    if (unlink(cache.c_str()) == 0 || errno == ENOENT) {
      if (FILE* f = fopen(marker.c_str(), "w")) {
        fputs(mode, f);
        fclose(f);
      }
      return true;
    }
  }
  return false;
}

bool configure_display(const char* spec) {
  if (!phone()) return false;
  // PhoneDisplay rounds to even points from the stock aspect through 21:9, or 22.5:9
  // when the app's Immersive setting is on. Its WIDTHS are these
  // (PhoneDisplayTest and tests/host/identitytest.cpp check both sides).
  unsigned w, h, scale;
  if (sscanf(spec, "%4ux%4u@%1u", &w, &h, &scale) != 3) return false;
  for (unsigned points : {320u, 346u, 360u, 390u, 406u, 460u, 520u}) {
    if ((scale == 2 || scale == 3) && w == points * scale && h % (2 * scale) == 0 &&
        h >= 2 * ((points * 422 + 195) / 390) * scale && h <= 2 * ((points * 5 + 2) / 4) * scale) {
      char mode[32];
      snprintf(mode, sizeof mode, "%ux%u@%u", w, h, scale);
      if (strcmp(spec, mode)) continue;
      g_id.panel_width = w;
      g_id.panel_height = h;
      g_id.panel_ppi = (460 * w + 585) / 1170;
      g_scale = scale;
      return true;
    }
  }
  return false;
}

bool phone() { get(); return strncmp(g_root_machine, "iPhone", 6) == 0; }
bool duo() { get(); return strcmp(g_root_machine, "iPhone19,4") == 0; }
bool homeview() { get(); return strcmp(g_root_machine, "HomeAccessory17,1") == 0; }
bool tv() {
  get();
  return strncmp(g_root_machine, "AppleTV", 7) == 0 || homeview();
}
bool watch() { get(); return strncmp(g_root_machine, "Watch", 5) == 0; }
bool vision() { get(); return strcmp(g_root_machine, "RealityDevice14,1") == 0; }
bool mac() { get(); return strncmp(g_root_machine, "Mac", 3) == 0; }

bool ipad() { get(); return strncmp(g_root_machine, "iPad", 4) == 0; }

bool ios() { return phone() || ipad(); }

void set_serial_override(const char* serial) {
  if (!serial || !serial[0]) {
    g_serial_override[0] = '\0';
  } else {
    snprintf(g_serial_override, sizeof g_serial_override, "%s", serial);
  }
  if (g_smbios_loaded && g_serial_override[0] != '\0' && strcmp(g_smbios.serial, g_serial_override) != 0) {
    snprintf(g_smbios.serial, sizeof g_smbios.serial, "%s", g_serial_override);
    char hp[path::kMax];
    if (path::resolve("/private/var/idroid/smbios.conf", true, hp) == 0) save_smbios(hp, g_smbios);
  }
}

const Smbios& smbios() {
  if (g_smbios_loaded) return g_smbios;
  g_smbios_loaded = true;
  generate_smbios(g_smbios);
  uint8_t bsu[16];
  make_uuid_v4(bsu, g_smbios.boot_session_uuid);

  char hp[path::kMax];
  if (path::resolve("/private/var/idroid/smbios.conf", true, hp) == 0) {
    struct stat st;
    if (stat(hp, &st) == 0 && st.st_size > 0) {
      load_smbios_file(hp, g_smbios);
      if (g_serial_override[0] != '\0' && strcmp(g_smbios.serial, g_serial_override) != 0) {
        snprintf(g_smbios.serial, sizeof g_smbios.serial, "%s", g_serial_override);
        save_smbios(hp, g_smbios);
      }
    } else {
      if (g_serial_override[0] != '\0') {
        snprintf(g_smbios.serial, sizeof g_smbios.serial, "%s", g_serial_override);
      }
      save_smbios(hp, g_smbios);
    }
  } else if (g_serial_override[0] != '\0') {
    snprintf(g_smbios.serial, sizeof g_smbios.serial, "%s", g_serial_override);
  }
  return g_smbios;
}

}  // namespace idroid::identity
