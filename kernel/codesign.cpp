// SPDX-License-Identifier: GPL-3.0-or-later

// Code signatures of guest executables: the identifier, team ID and entitlements from the
// Mach-O's embedded signature (LC_CODE_SIGNATURE superblob), for csops. Nothing is
// verified; the firmware's binaries are all platform binaries.
#include <fcntl.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "darwin.h"
#include "log.h"
#include "path.h"
#include "proc.h"
#include "trap.h"

namespace idroid::trap {
namespace {

namespace d = idroid::darwin;

uint32_t be32(const uint8_t* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }
uint32_t le32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }

struct Sig {
  uint32_t hash;
  char path[256];
  char ident[256];
  char team[64];
  uint8_t* ents;      // XML entitlements blob, with its header
  uint32_t ents_len;
  uint8_t* der;       // DER entitlements blob, with its header
  uint32_t der_len;
};

constexpr int kCache = 512;
std::mutex g_sig_mu;
Sig g_cache[kCache];
int g_next;
int g_count;

uint32_t path_hash(const char* s) {
  uint32_t h = 2166136261u;
  for (const auto* p = reinterpret_cast<const unsigned char*>(s); *p; ++p)
    h = (h ^ *p) * 16777619u;
  return h;
}

// Reads the signature of a (thin or fat) arm64e Mach-O.
bool load(const char* guest_path, Sig* s) {
  char hp[path::kMax];
  if (path::resolve(guest_path, true, hp)) return false;
  int fd = open(hp, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  uint8_t h[32];
  uint64_t base = 0;
  bool ok = false;
  if (pread(fd, h, 32, 0) == 32 && be32(h) == 0xCAFEBABE) {  // fat: pick arm64
    uint32_t n = be32(h + 4);
    for (uint32_t i = 0; i < n && i < 8; ++i) {
      uint8_t a[20];
      if (pread(fd, a, 20, 8 + i * 20) != 20) break;
      if (be32(a) == 0x0100000C) { base = be32(a + 8); if ((be32(a + 4) & 0xff) == 2) break; }
    }
    pread(fd, h, 32, static_cast<off_t>(base));
  }
  if (le32(h) == 0xFEEDFACF) {
    uint32_t ncmds = le32(h + 16), sz = le32(h + 20);
    uint8_t* cmds = static_cast<uint8_t*>(malloc(sz));
    if (pread(fd, cmds, sz, static_cast<off_t>(base + 32)) == static_cast<ssize_t>(sz)) {
      for (uint32_t i = 0, off = 0; i < ncmds && off + 8 <= sz; ++i) {
        uint32_t cmd = le32(cmds + off), csz = le32(cmds + off + 4);
        if (cmd == 0x1d) {  // LC_CODE_SIGNATURE
          uint32_t dataoff = le32(cmds + off + 8), datasize = le32(cmds + off + 12);
          uint8_t* blob = static_cast<uint8_t*>(malloc(datasize));
          if (pread(fd, blob, datasize, static_cast<off_t>(base + dataoff)) == static_cast<ssize_t>(datasize) &&
              be32(blob) == 0xfade0cc0) {
            uint32_t count = be32(blob + 8);
            for (uint32_t k = 0; k < count; ++k) {
              uint32_t type = be32(blob + 12 + k * 8), boff = be32(blob + 16 + k * 8);
              if (boff + 8 > datasize) continue;
              const uint8_t* b = blob + boff;
              uint32_t magic = be32(b), blen = be32(b + 4);
              if (boff + blen > datasize) continue;
              if (type == 0 && magic == 0xfade0c02) {
                uint32_t version = be32(b + 8), ioff = be32(b + 20);
                if (ioff < blen) snprintf(s->ident, sizeof s->ident, "%s", reinterpret_cast<const char*>(b + ioff));
                if (version >= 0x20200) {
                  uint32_t toff = be32(b + 48);
                  if (toff && toff < blen) snprintf(s->team, sizeof s->team, "%s", reinterpret_cast<const char*>(b + toff));
                }
                ok = true;
              } else if (magic == 0xfade7171) {
                s->ents = static_cast<uint8_t*>(malloc(blen));
                memcpy(s->ents, b, blen);
                s->ents_len = blen;
              } else if (magic == 0xfade7172) {
                s->der = static_cast<uint8_t*>(malloc(blen));
                memcpy(s->der, b, blen);
                s->der_len = blen;
              }
            }
          }
          free(blob);
        }
        off += csz;
      }
    }
    free(cmds);
  }
  close(fd);
  return ok;
}

const Sig* sig_of(const char* guest_path) {
  const uint32_t h = path_hash(guest_path);
  for (int i = 0; i < g_count; ++i)
    if (g_cache[i].hash == h && strcmp(g_cache[i].path, guest_path) == 0) return &g_cache[i];
  const int idx = g_next++ % kCache;
  if (g_count < kCache) ++g_count;
  Sig& s = g_cache[idx];
  free(s.ents);
  free(s.der);
  s = {};
  s.hash = h;
  snprintf(s.path, sizeof s.path, "%s", guest_path);
  load(guest_path, &s);
  return &s;
}


void der_append_tlv(std::vector<uint8_t>& dst, uint8_t tag, const void* body, size_t len) {
  dst.push_back(tag);
  if (len < 128) {
    dst.push_back(static_cast<uint8_t>(len));
  } else if (len < 256) {
    dst.push_back(0x81);
    dst.push_back(static_cast<uint8_t>(len));
  } else {
    dst.push_back(0x82);
    dst.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
    dst.push_back(static_cast<uint8_t>(len & 0xff));
  }
  const auto* p = static_cast<const uint8_t*>(body);
  dst.insert(dst.end(), p, p + len);
}

std::vector<uint8_t> der_utf8(const std::string& s) {
  std::vector<uint8_t> out;
  der_append_tlv(out, 0x0c, s.data(), s.size());
  return out;
}

std::vector<uint8_t> der_pair(const std::string& key, const std::vector<uint8_t>& val) {
  std::vector<uint8_t> body = der_utf8(key);
  body.insert(body.end(), val.begin(), val.end());
  std::vector<uint8_t> seq;
  der_append_tlv(seq, 0x30, body.data(), body.size());
  return seq;
}

// Synthesizes minimal XML (0xfade7171) or Apple CoreEntitlements DER (0xfade7172) entitlements
// for third-party user apps whose ad-hoc signature lacks them, so securityd keychain queries
// (SecItemCopyMatching / SecItemAdd) succeed instead of returning errSecMissingEntitlement (-34018).
std::vector<uint8_t> synthesize_user_app_entitlements(const char* gpath, const Sig* s, bool want_der) {
  std::string ident = s->ident[0] ? std::string(s->ident) : std::string();
  if (ident.empty()) {
    const char* base = strrchr(gpath, '/');
    ident = (base && base[1]) ? std::string(base + 1) : std::string(gpath);
  }
  std::string team = s->team[0] ? std::string(s->team) : std::string("IDROID0000");
  std::string app_id = team + "." + ident;

  std::vector<uint8_t> payload;
  if (!want_der) {
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n<dict>\n"
        "  <key>application-identifier</key>\n"
        "  <string>" + app_id + "</string>\n"
        "  <key>com.apple.developer.team-identifier</key>\n"
        "  <string>" + team + "</string>\n"
        "  <key>get-task-allow</key>\n"
        "  <true/>\n"
        "  <key>keychain-access-groups</key>\n"
        "  <array>\n    <string>" + app_id + "</string>\n  </array>\n"
        "</dict>\n</plist>\n";
    payload.assign(xml.begin(), xml.end());
  } else {
    uint8_t true_val = 0xff;
    std::vector<uint8_t> bool_true;
    der_append_tlv(bool_true, 0x01, &true_val, 1);

    std::vector<uint8_t> kcg_elem = der_utf8(app_id);
    std::vector<uint8_t> kcg_seq;
    der_append_tlv(kcg_seq, 0x30, kcg_elem.data(), kcg_elem.size());

    std::vector<uint8_t> pairs;
    auto add = [&](const std::vector<uint8_t>& v) { pairs.insert(pairs.end(), v.begin(), v.end()); };
    add(der_pair("application-identifier", der_utf8(app_id)));
    add(der_pair("com.apple.developer.team-identifier", der_utf8(team)));
    add(der_pair("get-task-allow", bool_true));
    add(der_pair("keychain-access-groups", kcg_seq));

    std::vector<uint8_t> dict;
    der_append_tlv(dict, 0xb0, pairs.data(), pairs.size());  // CoreEntitlements dict tag

    uint8_t ver_one = 1;
    std::vector<uint8_t> outer_body;
    der_append_tlv(outer_body, 0x02, &ver_one, 1);
    outer_body.insert(outer_body.end(), dict.begin(), dict.end());

    der_append_tlv(payload, 0x70, outer_body.data(), outer_body.size());  // CoreEntitlements root tag
  }

  uint32_t total = static_cast<uint32_t>(8 + payload.size());
  uint32_t magic = __builtin_bswap32(want_der ? 0xfade7172u : 0xfade7171u);
  uint32_t len_be = __builtin_bswap32(total);
  std::vector<uint8_t> blob(total);
  memcpy(blob.data(), &magic, 4);
  memcpy(blob.data() + 4, &len_be, 4);
  memcpy(blob.data() + 8, payload.data(), payload.size());
  return blob;
}

int copy_token(const void* start, uint32_t length, uint64_t usize, uint64_t uaddr) {
  uint8_t fake[8] = {};
  if (usize < 8) return d::ERANGE_;
  if (!start) {
    memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
    return 0;
  }
  if (usize < length) {
    uint32_t l = __builtin_bswap32(length);
    memcpy(fake + 4, &l, 4);
    memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
    return d::ERANGE_;
  }
  memcpy(reinterpret_cast<void*>(uaddr), start, length);
  return 0;
}

}  // namespace

// The value of an entitlement in a program's signature, read from the XML form
// (<key>NAME</key> followed by the value): "" when the entitlement is absent or false, the
// text of its first string when it is a string or a list of strings, "true" otherwise.
bool entitlement(const char* guest_path, const char* key, char* out, size_t cap) {
  out[0] = 0;
  std::lock_guard<std::mutex> lock(g_sig_mu);
  const Sig* s = sig_of(guest_path);
  if (!s->ents || s->ents_len <= 8) return false;
  char want[200];
  int n = snprintf(want, sizeof want, "<key>%s</key>", key);
  const char* p = static_cast<const char*>(memmem(s->ents + 8, s->ents_len - 8, want, static_cast<size_t>(n)));
  if (!p) return false;
  const char* end = reinterpret_cast<const char*>(s->ents) + s->ents_len;
  p += n;
  auto skip = [&](const char* tag) {
    while (p < end && (*p == ' ' || *p == '\n' || *p == '\t' || *p == '\r')) ++p;
    size_t len = strlen(tag);
    if (static_cast<size_t>(end - p) < len || memcmp(p, tag, len)) return false;
    p += len;
    return true;
  };
  if (skip("<false/>")) return false;
  skip("<array>");
  if (skip("<string>")) {
    const char* e = static_cast<const char*>(memmem(p, static_cast<size_t>(end - p), "</string>", 9));
    size_t len = e ? static_cast<size_t>(e - p) : 0;
    if (len >= cap) len = cap - 1;
    memcpy(out, p, len);
    out[len] = 0;
  } else {
    snprintf(out, cap, "true");
  }
  return true;
}

// csops(pid, ops, useraddr, usersize) / csops_audittoken(..., token)
Sys csops(Ctx&, const uint64_t* a) {
  int32_t pid = static_cast<int32_t>(a[0]);
  uint32_t ops = static_cast<uint32_t>(a[1]);
  uint64_t uaddr = a[2], usize = a[3];
  char gpath[256];
  if (!proc::path_of(pid ? pid : proc::self_pid(), gpath, sizeof gpath)) return Sys::fail(d::ESRCH_);
  const bool is_user_app = strncmp(gpath, "/private/var/containers/Bundle/Application/", 43) == 0 ||
                           strncmp(gpath, "/var/containers/Bundle/Application/", 35) == 0;
  switch (ops) {
    case 0: {  // STATUS: platform binaries carry full platform flags; third-party user apps
               // must NOT carry CS_PLATFORM_BINARY / CS_DYLD_PLATFORM / CS_REQUIRE_LV so dyld
               // allows loading their embedded third-party frameworks and dylibs.
      uint32_t flags = is_user_app
          ? (0x1 | 0x2 | 0x4000 | 0x20000000)  // CS_VALID | CS_ADHOC | CS_ENTITLEMENTS_VALIDATED | CS_SIGNED
          : (0x1 | 0x100 | 0x200 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x2000000 | 0x4000000 | 0x20000000);
      if (usize >= 4) memcpy(reinterpret_cast<void*>(uaddr), &flags, 4);
      return Sys::ok();
    }
    case 5: {  // CDHASH: non-zero deterministic 20-byte digest from the executable's path
      if (usize < 20) return Sys::fail(d::EINVAL_);
      uint8_t cdhash[20];
      uint64_t h1 = 14695981039346656037ull, h2 = 0x9e3779b97f4a7c15ull;
      for (const auto* p = reinterpret_cast<const uint8_t*>(gpath); *p; ++p) {
        h1 = (h1 ^ *p) * 1099511628211ull;
        h2 = (h2 ^ (*p + 0x9e3779b9u)) * 0xbf58476d1ce4e5b9ull;
      }
      uint32_t h3 = static_cast<uint32_t>(h1 ^ (h2 >> 32)) | 1u;
      memcpy(cdhash, &h1, 8);
      memcpy(cdhash + 8, &h2, 8);
      memcpy(cdhash + 16, &h3, 4);
      memcpy(reinterpret_cast<void*>(uaddr), cdhash, 20);
      return Sys::ok();
    }
    case 7: case 16: {  // ENTITLEMENTS_BLOB, DER_ENTITLEMENTS_BLOB
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath);
      const void* ptr = ops == 7 ? s->ents : s->der;
      uint32_t len = ops == 7 ? s->ents_len : s->der_len;
      std::vector<uint8_t> synth;
      if (!ptr && is_user_app) {
        synth = synthesize_user_app_entitlements(gpath, s, ops == 16);
        ptr = synth.data();
        len = static_cast<uint32_t>(synth.size());
      }
      int e = copy_token(ptr, len, usize, uaddr);
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 11: case 14: {  // IDENTITY, TEAMID
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath);
      const char* id = ops == 11 ? s->ident : s->team;
      if (!id[0] && ops == 11) {
        const char* base = strrchr(gpath, '/');
        id = base && base[1] ? base + 1 : gpath;
      }
      if (!id[0] && ops == 14 && is_user_app) {
        id = "IDROID0000";
      }
      if (!id[0]) return Sys::fail(d::ENOENT_);
      if (usize < 8) return Sys::fail(d::ERANGE_);
      uint32_t idlen = static_cast<uint32_t>(strlen(id)) + 1, len = idlen + 8;
      uint8_t fake[8] = {};
      uint32_t l = __builtin_bswap32(len);
      memcpy(fake + 4, &l, 4);
      memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
      if (usize < len) return Sys::fail(d::ERANGE_);
      memcpy(reinterpret_cast<uint8_t*>(uaddr) + 8, id, idlen);
      return Sys::ok();
    }
    case 17: {  // VALIDATION_CATEGORY: platform (1) for system, development (3) for user apps
      uint32_t cat = is_user_app ? 3 : 1;
      if (usize >= 4) memcpy(reinterpret_cast<void*>(uaddr), &cat, 4);
      return Sys::ok();
    }
    case 1: case 2: case 3: case 8: case 9: case 12: case 13: case 15:
      return Sys::ok();  // mark/clear operations
    default:
      ILOG(kMissing, "csops op %u", ops);
      return Sys::fail(d::EINVAL_);
  }
}

}  // namespace idroid::trap
