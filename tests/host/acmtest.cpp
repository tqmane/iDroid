// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the Apple Credential Manager stand-in: SEPControl, verify policy, and a Mac's
// password check.
//   scripts/test-host.sh
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "../../kernel/acm.h"
#include "../../kernel/acm_password.h"
#include "admin_record.h"

static int failures;

static void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

namespace {

void add(std::vector<uint8_t>& v, uint32_t word) {
  uint8_t b[4];
  memcpy(b, &word, 4);
  v.insert(v.end(), b, b + 4);
}

// A SEPControl request as the client library lays it out: header, context, one parameter
// per entry of `parameters` (its length), then the input.
std::vector<uint8_t> request(const std::vector<uint32_t>& input,
                             const std::vector<uint32_t>& parameters = {}) {
  std::vector<uint8_t> v = {'D', 'R', 'C', 'S', 0x33, 0, 0, 2};
  v.resize(8 + 16);
  add(v, static_cast<uint32_t>(parameters.size()));
  for (uint32_t bytes : parameters) {
    add(v, 1);
    add(v, bytes);
    v.resize(v.size() + bytes);
  }
  add(v, static_cast<uint32_t>(4 * input.size()));
  for (uint32_t word : input) add(v, word);
  return v;
}

// The answer's length, or -1 for a request refused.
long answer(const std::vector<uint8_t>& v, size_t size) {
  uint32_t length = 0xffffffff;
  return idroid::acm::sep_control(v.data(), size, length) ? static_cast<long>(length) : -1;
}
long answer(const std::vector<uint8_t>& v) { return answer(v, v.size()); }

// A verify-policy request: header, context, the policy's name, then its flags.
std::vector<uint8_t> verify(const char* policy) {
  std::vector<uint8_t> v = {'D', 'R', 'C', 'S', 0x03, 0, 0, 2};
  v.resize(8 + 16);
  v.insert(v.end(), policy, policy + strlen(policy) + 1);
  v.push_back(1);
  v.resize(v.size() + 8);
  return v;
}

bool owner(const std::vector<uint8_t>& v, size_t size) {
  return idroid::acm::device_owner_policy(v.data(), size);
}
bool owner(const std::vector<uint8_t>& v) { return owner(v, v.size()); }

std::vector<uint8_t> env_var(uint32_t id) {
  std::vector<uint8_t> v = {'D', 'R', 'C', 'S', 0x19, 0, 0, 2};
  add(v, id);
  return v;
}

std::vector<uint8_t> acl_request(uint8_t cmd, const std::vector<uint8_t>& constraint,
                                 const std::vector<uint8_t>* operation = nullptr,
                                 const std::vector<uint32_t>& param_lens = {}) {
  std::vector<uint8_t> v = {'D', 'R', 'C', 'S', cmd, 0, 0, 2};
  v.resize(8 + 16, 0xaa);
  add(v, static_cast<uint32_t>(constraint.size()));
  v.insert(v.end(), constraint.begin(), constraint.end());
  if (operation) {
    add(v, static_cast<uint32_t>(operation->size()));
    v.insert(v.end(), operation->begin(), operation->end());
  }
  v.push_back(1);  // preflight
  add(v, 0);       // max_global_cred_age
  add(v, static_cast<uint32_t>(param_lens.size()));
  for (uint32_t len : param_lens) {
    add(v, 7);
    add(v, len);
    v.resize(v.size() + len, 0x11);
  }
  return v;
}

// ---- A Mac's password check (kernel/acm_password.h) ----

const uint8_t* text(const char* s) { return reinterpret_cast<const uint8_t*>(s); }

void password_primitives() {
  using namespace idroid::aks::crypto;
  std::vector<uint8_t> out(64);
  sha512(text("abc"), 3, out.data());
  check(out == unhex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"), "SHA-512 of abc");
  const std::vector<uint8_t> a(200, 'a');
  sha512(a.data(), a.size(), out.data());
  check(out == unhex("4b11459c33f52a22ee8236782714c150a3b2c60994e9acee17fe68947a3e6789"
                     "f31e7668394592da7bef827cddca88c4e6f86e4df7ed1ae6cba71f3e98faee9f"),
        "SHA-512 over two blocks");
  out.resize(100);
  pbkdf2_sha512(text("password"), 8, text("salt"), 4, 3, out.data(), out.size());
  check(out == unhex("b6b07cb2cebf4ad84468391a543824fccffe0e0769dbe6bddf10a65673c4b648"
                     "e612d44918f9ce9a19a1294cf5140628084ba994c3b21a4ef4741220b811c633"
                     "cfc0641fccbcc4164f1bbfcb1f33f595ae9aa4a33ddcce570157775980362c0e"
                     "e28aa340"), "PBKDF2-HMAC-SHA512 over two blocks");
  // AES-256-GCM, test case 14 of the GCM specification: a zero key, IV and block.
  const std::vector<uint8_t> zero(32);
  uint8_t sealed[16], tag[16], opened[16];
  aes256_gcm(zero.data(), zero.data(), 12, zero.data(), 16, false, sealed, tag);
  check(std::vector<uint8_t>(sealed, sealed + 16) == unhex("cea7403d4d606b6e074ec5d3baf39d18") &&
            std::vector<uint8_t>(tag, tag + 16) == unhex("d0d1c8a799996bf0265b98b5d48ab919"),
        "AES-256-GCM seals");
  check(aes256_gcm_open(zero.data(), zero.data(), 12, sealed, 16, tag, opened) &&
            !memcmp(opened, zero.data(), 16), "AES-256-GCM opens");
  tag[0] ^= 1;
  check(!aes256_gcm_open(zero.data(), zero.data(), 12, sealed, 16, tag, opened), "AES-256-GCM refuses a wrong tag");
}

void password_records() {
  using namespace idroid::acm;
  // A password a Mac's sheet sealed, "darwin", with the seed and context of tiann/iDroid#3998.
  const auto seed = unhex("4a0f06a22d9a2a3849ab7a6aefa3f346c974f764ac5d33c2aa2ae30c911a295b");
  auto context = unhex("35d692dc4d460e98848f9ee9a2209b5b");
  const auto sealed = unhex("021f5c11d0ed259c9c4748caebfb9490c853c7a74d0470abd1c2ff5b00bd3184f710dd5543e675");
  std::string password;
  check(open_password(seed.data(), context.data(), sealed.data(), sealed.size(), password) &&
            password == "darwin", "a password sealed by a Mac opens");
  check(!open_password(seed.data(), context.data(), sealed.data(), 32, password), "a short one is refused");
  context[0] ^= 1;
  check(!open_password(seed.data(), context.data(), sealed.data(), sealed.size(), password) &&
            password.empty(), "one sealed for another context is refused");

  const auto record = unhex(kRecord);
  check(record_matches(record, "correct horse"), "a record matches its password");
  check(!record_matches(record, "correct horsf") && !record_matches(record, ""), "and no other");
  check(group_users(unhex(kGroup)) == std::vector<std::string>{"root", "user"}, "a group's users");
  // A list cut short or with any byte changed is read within its bounds (run with ASan).
  size_t matched = 0;
  for (size_t n = 0; n < record.size(); ++n) matched += record_matches({record.begin(), record.begin() + n}, "x");
  // Not the iteration count's bytes (an integer, 0x11, of 1000): they only make it slow.
  const uint8_t count[] = {0x11, 0x03, 0xe8};
  const size_t iterations = std::search(record.begin(), record.end(), count, count + 3) - record.begin();
  check(iterations < record.size(), "the record's iteration count");
  for (size_t n = 0; n < record.size(); ++n) {
    if (n > iterations && n < iterations + sizeof count) continue;
    auto bad = record;
    bad[n] ^= 0xff;
    matched += record_matches(bad, "x");
  }
  check(matched == 0, "damaged records match nothing");
  const auto group = unhex(kGroup);
  size_t most = 0, changed = 0;
  for (size_t n = 0; n < group.size(); ++n) {
    auto bad = group;
    bad[n] ^= 0xff;
    const auto users = group_users(bad);
    most = std::max(most, users.size());
    changed += users != group_users(group);
  }
  check(changed && most == 2, "a damaged group names no more users than it lists");
}

// What coreauthd sends for one sheet: the answers, with "correct horse" the password taken.
struct Sheet {
  idroid::acm::Contexts contexts;
  std::vector<uint8_t> id = std::vector<uint8_t>(16, 0x11), out;
  using Answer = idroid::acm::Contexts::Answer;

  Answer send(uint8_t command, const std::vector<uint8_t>& body, uint32_t room = 128) {
    std::vector<uint8_t> v = {'D', 'R', 'C', 'S', command, 0, 0, 2};
    if (command != 0x19) v.insert(v.end(), id.begin(), id.end());
    v.insert(v.end(), body.begin(), body.end());
    return contexts.serve(v.data(), v.size(), room, out,
                          [](const std::string& p) { return p == "correct horse"; });
  }
  std::vector<uint8_t> data_request(uint32_t type, bool size_only) {
    std::vector<uint8_t> v;
    add(v, type);
    v.push_back(size_only);
    return v;
  }
  void give(const std::string& password) {
    send(0x29, data_request(0x0d, false));
    uint8_t key[32];
    std::vector<uint8_t> sealed(1 + 16 + password.size() + 16, 0x5a);
    sealed[0] = 2;
    idroid::acm::transport_key(out.data(), id.data(), key);
    idroid::aks::crypto::aes256_gcm(key, sealed.data() + 1, 16, text(password.c_str()), password.size(), false,
                                    sealed.data() + 17, sealed.data() + 17 + password.size());
    std::vector<uint8_t> body;
    add(body, 7);
    add(body, static_cast<uint32_t>(sealed.size()));
    body.insert(body.end(), sealed.begin(), sealed.end());
    send(0x28, body);
  }
  bool satisfied(const char* policy = "DeviceOwnerAuthentication") {
    std::vector<uint8_t> body(text(policy), text(policy) + strlen(policy) + 1);
    return send(0x03, body) == Answer::kDone && out.size() >= 4 && out[0] == 1;
  }
};

void password_sheet() {
  using Answer = Sheet::Answer;
  const std::vector<uint8_t> seed(32, 0x22);
  Sheet s;
  s.contexts.add(s.id.data(), seed.data());
  check(!s.satisfied() && s.out == std::vector<uint8_t>(128), "a new context satisfies nothing and names no requirement");
  check(s.send(0x29, s.data_request(0x0d, true)) == Answer::kDone && s.out == std::vector<uint8_t>{32, 0, 0, 0} &&
            s.send(0x29, s.data_request(0x0d, false)) == Answer::kDone && s.out == seed, "its seed");
  check(s.send(0x29, s.data_request(0x0d, false), 31) == Answer::kNoRoom, "no room for the seed");
  s.give("wrong");
  check(!s.satisfied() && s.send(0x29, s.data_request(7, false)) == Answer::kNotMine,
        "a wrong password satisfies nothing and is not kept");
  s.give("correct horse");
  check(s.satisfied() && s.out.size() == 20, "the right one satisfies the device owner's policy");
  check(!s.satisfied("DeviceOwnerAuthenticationWithBiometrics"), "but not biometry's");
  check(s.send(0x29, s.data_request(7, false)) == Answer::kDone && s.out.size() == 33 + 13, "it is read back sealed");
  s.id[0] ^= 1;
  check(!s.satisfied(), "another context is not satisfied by it");
  s.id[0] ^= 1;
  s.give("wrong");
  check(!s.satisfied(), "a wrong one after it takes it away");
  s.give("correct horse");
  s.send(0x28, {7, 0, 0, 0, 0, 0, 0, 0});
  check(!s.satisfied(), "so does an empty one");
  s.give("correct horse");
  s.send(0x06, {});
  check(!s.satisfied(), "and removing the credentials");
  check(s.send(0x28, {7, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}) == Answer::kNotMine, "a length past the request is refused");
  s.give("correct horse");
  s.contexts.clear();
  check(!s.satisfied() && s.contexts.size() == 0, "and forgetting them all");
  s.contexts.add(s.id.data(), seed.data());
  s.give("correct horse");
  s.send(0x02, {});
  check(!s.satisfied() && s.contexts.size() == 0, "a deleted context is gone");
  check(s.send(0x19, {0x45, 0, 0, 0}, 18) == Answer::kDone && s.out.size() == 18 && s.out[0] == 32,
        "the pool of disposable contexts has room");
  check(s.send(0x19, {16, 0, 0, 0}) == Answer::kNotMine, "other variables are answered as before");

  for (size_t i = 0; i <= idroid::acm::Contexts::kMax; ++i) {
    s.id.assign(16, static_cast<uint8_t>(i));
    s.contexts.add(s.id.data(), seed.data());
  }
  check(s.contexts.size() == idroid::acm::Contexts::kMax, "no more contexts than the limit");
  s.give("correct horse");
  check(s.satisfied(), "and the newest is one of them");
}

void context_seeds() {
  using namespace idroid::acm;
  SharedContexts contexts;
  constexpr int32_t owner = 71, peer = 72;
  std::vector<uint8_t> req{'D','R','C','S',0x29,0,0,2};
  req.resize(kPrefixSize);
  req[8] = 1;
  add(req, 13);
  req.push_back(1);
  add(req, 0);
  const auto* p = reinterpret_cast<const char*>(req.data());
  uint8_t buf[kSeedSize]{};
  uint32_t cap = 4;
  auto rng = [](uint8_t* b, size_t n) {
    static uint8_t next = 1;
    memset(b, next++, n);
    return true;
  };
  auto read = [&] { return contexts.read(p, req.size(), buf, cap, rng, owner); };
  check(read() == DataReply::kMissing, "unknown context has no seed");
  check(contexts.create(req.data() + 8, owner) && !contexts.create(req.data() + 8, owner), "context must be new");
  check(read() == DataReply::kOk && cap == 4 && buf[0] == kSeedSize, "seed size query");
  req[28] = 0;
  check(read() == DataReply::kNoSpace, "short seed output rejected");
  cap = sizeof buf;
  check(contexts.read(p, req.size(), buf, cap, [](uint8_t*, size_t) {return false;}, owner) ==
            DataReply::kRandomError, "RNG failure cannot return a seed");
  check(read() == DataReply::kOk && cap == sizeof buf && buf[0] == 1, "seed generated on demand");
  check(read() == DataReply::kOk && buf[0] == 1, "seed stable within one context");
  req[8] = 2;
  check(contexts.create(req.data() + 8, owner) && read() == DataReply::kOk && buf[0] == 2, "separate contexts");
  contexts.remove(p, kPrefixSize, owner);
  check(read() == DataReply::kMissing, "deleted seed unavailable");
  req[8] = 1;
  check(read() == DataReply::kOk && buf[0] == 1, "deletion isolated");
  check(contexts.read(p, req.size(), buf, cap, rng, peer) == DataReply::kMissing, "private before export");
  check(!contexts.export_id(p, kPrefixSize, peer), "only the owner may export");
  check(contexts.export_id(p, kPrefixSize, owner), "export context");
  check(contexts.read(p, req.size(), buf, cap, rng, peer) == DataReply::kOk && buf[0] == 1,
        "peer sees the same seed after export");
  req[28] = 2;
  check(read() == DataReply::kInvalid, "bad size flag rejected");
  req[28] = 1;
  check(contexts.read(p, req.size()-1, buf, cap, rng, owner) == DataReply::kInvalid, "short request rejected");
  req[24] = 8;
  check(read() == DataReply::kOther, "unrelated context data is not a seed");
  req[24] = 5;
  auto store = req;
  store[4] = 0x28;
  store.resize(kPrefixSize + 12);
  store[28] = 0;
  auto write = [&](int32_t pid) {
    return contexts.set_empty(reinterpret_cast<const char*>(store.data()), store.size(), pid);
  };
  check(read() == DataReply::kMissing, "unset is distinct from empty");
  check(write(peer) == DataReply::kMissing, "peer cannot overwrite data");
  check(write(owner) == DataReply::kOk, "store empty secure buffer");
  uint32_t length = 1;
  const auto result = contexts.read(p, req.size(), buf, cap, rng, peer);
  memcpy(&length, buf, 4);
  check(result == DataReply::kOk && cap == 4 && !length, "peer can query empty length");
  req[28] = 0;
  check(read() == DataReply::kOk && !cap, "zero length read");
  req[24] = 7;
  check(read() == DataReply::kMissing, "types are separate");
  store[24] = 13;
  check(write(owner) == DataReply::kOther, "seed cannot be replaced");
  store[24] = 7;
  store[32] = 1;
  check(write(owner) == DataReply::kOther, "parameters unsupported");
  store[32] = 0;
  store[28] = 1;
  check(write(owner) == DataReply::kInvalid, "truncated value");
  store.push_back(0);
  check(write(owner) == DataReply::kOther, "non-empty value unsupported");
  store[28] = 0;
  check(write(owner) == DataReply::kInvalid, "trailing byte rejected");
  store.pop_back();
  contexts.release(peer);
  check(write(owner) == DataReply::kOk, "owner survives peer exit");
  contexts.release(owner);
  check(write(owner) == DataReply::kMissing && read() == DataReply::kMissing, "owner exit clears data");
}

}  // namespace

int main() {
  context_seeds();
  const auto v16 = env_var(16), v20 = env_var(20), v69 = env_var(69);
  check(v16.size() == 12, "GetEnvironmentVariable request is 12 bytes");
  check(idroid::acm::absent_env_variable(v16.data(), v16.size()), "preboot variable 16 is absent");
  check(idroid::acm::absent_env_variable(v20.data(), v20.size()), "preboot variable 20 is absent");
  check(!idroid::acm::absent_env_variable(v69.data(), v69.size()), "pool info variable 69 keeps zero reply");
  check(!idroid::acm::absent_env_variable(v16.data(), 8), "truncated env variable request is not absent");

  const auto policy = verify("DeviceOwnerAuthentication");
  check(policy.size() == 59, "the device owner's request is the 59 bytes seen");
  check(owner(policy), "DeviceOwnerAuthentication is answered");
  check(owner(verify("DeviceOwnerAuthenticationWithBiometrics")), "and with biometrics");
  check(owner(verify("DeviceAdminAuthentication")), "DeviceAdminAuthentication is answered");
  check(owner(verify("DeviceAdminAuthenticationWithBiometrics")), "admin with biometrics");
  check(!owner(verify("DeviceRegistration")), "another policy is not");
  check(!owner(policy, 24) && !owner(policy, 49), "a name cut short is refused");
  const char* pname = idroid::acm::policy_name(policy.data(), policy.size());
  check(pname && !strcmp(pname, "DeviceOwnerAuthentication"), "policy_name returns policy string");
  check(!idroid::acm::policy_name(policy.data(), 24), "policy_name rejects truncated request");
  const auto* reply = idroid::acm::kUnsatisfiedPasscode;
  check(sizeof idroid::acm::kUnsatisfiedPasscode == 24, "verdict, header and data: 24 bytes");
  check(reply[0] == 0, "the policy is not satisfied");
  check(reply[1] == 1 && reply[4] == 4, "a passcode requirement with 4 bytes of data");

  const auto status = request({1, 2, 0});
  check(status.size() == 44, "the ratchet's status request is the 44 bytes seen");
  check(answer(status) == 0x200, "the ratchet's configuration and status: 512 bytes");
  check(answer(request({1, 2, 0}, {0, 5})) == 0x200, "parameters before the input are skipped");
  check(answer(request({1, 1, 0})) == 0, "the ratchet's reset: an empty answer");
  check(answer(request({2, 2, 0})) == 0, "another control code: an empty answer");
  check(answer(request({})) == 0, "no input: an empty answer");
  bool refused = true;
  for (size_t size = 0; size < status.size(); ++size) refused = refused && answer(status, size) == -1;
  check(refused, "a request cut short is refused");
  auto bad = request({1, 2, 0}, {4});
  memset(bad.data() + 32, 0xff, 4);  // the parameter's length
  check(answer(bad) == -1, "a parameter longer than the request is refused");

  // External-form lookup (0x12 / 0x25)
  static idroid::acm::ContextTable table{};
  std::vector<uint8_t> ctx_req = {'D', 'R', 'C', 'S', 0x05, 0, 0, 2};
  const uint8_t id_a[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  const uint8_t id_b[16] = {2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  ctx_req.insert(ctx_req.end(), id_a, id_a + 16);
  const uint8_t* parsed = nullptr;
  check(idroid::acm::extract_context_id(ctx_req.data(), ctx_req.size(), parsed) &&
            !memcmp(parsed, id_a, 16),
        "extract_context_id reads the 16-byte id at offset 8");
  check(!idroid::acm::extract_context_id(ctx_req.data(), 23, parsed),
        "truncated request has no context id");
  uint32_t tn_a = table.create(id_a);
  uint32_t tn_check = 0;
  check(tn_a != 0, "create returns non-zero tracking number");
  check(table.lookup(id_a, tn_check) && tn_check == tn_a, "lookup finds created context and tracking number");
  check(!table.lookup(id_b, tn_check), "lookup misses absent context");
  check(table.active_count() == 1, "active_count tracks live contexts");
  check(!table.is_authenticated(id_a), "fresh context is not authenticated");
  table.set_authenticated(id_a, true);
  check(table.is_authenticated(id_a), "context becomes authenticated after credential add");
  check(!table.is_authenticated(id_b), "unrelated context stays unauthenticated");
  check(sizeof idroid::acm::kSatisfiedPolicy == 4 && idroid::acm::kSatisfiedPolicy[0] == 1,
        "satisfied policy reply is 4 bytes with verdict 1");
  table.set_authenticated(id_a, false);
  check(!table.is_authenticated(id_a), "removing credentials clears authentication");
  table.set_authenticated(id_a, true);
  table.remove(id_a);
  check(!table.lookup(id_a, tn_check), "deleted context is not found by lookup");
  check(table.active_count() == 0, "active_count drops on remove");
  check(!table.is_authenticated(id_a), "deleting context clears authentication");
  for (size_t i = 0; i < idroid::acm::ContextTable::kCapacity + 4; ++i) {
    uint8_t id[16] = {};
    id[0] = static_cast<uint8_t>(i);
    uint32_t tn = table.create(id);
    check(tn != 0, "created tracking numbers stay non-zero");
    table.set_authenticated(id, true);
  }
  uint8_t newest[16] = {};
  newest[0] = static_cast<uint8_t>(idroid::acm::ContextTable::kCapacity + 3);
  check(table.is_authenticated(newest), "context table evicts oldest slot on overflow");

  // Parsers & storage for 0x04, 0x16, 0x19, 0x28, 0x29, 0x2c, 0x35.
  check(idroid::acm::kServerVersion == 2, "getServerVersion reports protocol version 2");
  const uint8_t id_src[16] = {10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25};
  const uint8_t id_dst[16] = {30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45};
  const uint8_t payload[5] = {0xde, 0xad, 0xbe, 0xef, 0x42};
  std::vector<uint8_t> set_req = {'D', 'R', 'C', 'S', 0x28, 0, 0, 2};
  set_req.insert(set_req.end(), id_src, id_src + 16);
  add(set_req, 77);
  add(set_req, sizeof payload);
  set_req.insert(set_req.end(), payload, payload + sizeof payload);
  set_req.resize(set_req.size() + 8);  // trailing parameter metadata
  const uint8_t* p_ctx = nullptr;
  const uint8_t* p_data = nullptr;
  uint32_t p_type = 0, p_len = 0;
  check(idroid::acm::parse_set_data(set_req.data(), set_req.size(), p_ctx, p_type, p_data, p_len) &&
            !memcmp(p_ctx, id_src, 16) && p_type == 77 && p_len == sizeof payload &&
            !memcmp(p_data, payload, sizeof payload),
        "parse_set_data parses header, context, type, len, and trailing bytes");
  check(!idroid::acm::parse_set_data(set_req.data(), 31, p_ctx, p_type, p_data, p_len),
        "parse_set_data rejects truncated header");
  check(!idroid::acm::parse_set_data(set_req.data(), 32 + 4, p_ctx, p_type, p_data, p_len),
        "parse_set_data rejects truncated payload");

  table.create(id_src);
  table.set_data(id_src, 77, payload, sizeof payload);
  uint8_t out_buf[16] = {};
  uint32_t out_len = 0;
  check(table.get_data(id_src, 77, out_buf, 4, out_len) == idroid::acm::LookupResult::kNoSpace &&
            out_len == sizeof payload,
        "get_data reports kNoSpace when buffer is too small");
  check(table.get_data(id_src, 77, out_buf, sizeof out_buf, out_len) ==
                idroid::acm::LookupResult::kFound &&
            out_len == sizeof payload && !memcmp(out_buf, payload, sizeof payload),
        "get_data returns stored bytes");

  std::vector<uint8_t> get_req = {'D', 'R', 'C', 'S', 0x29, 0, 0, 2};
  get_req.insert(get_req.end(), id_src, id_src + 16);
  add(get_req, 77);
  bool size_only = true;
  check(idroid::acm::parse_get_data(get_req.data(), get_req.size(), p_ctx, p_type, size_only) &&
            !memcmp(p_ctx, id_src, 16) && p_type == 77 && !size_only,
        "parse_get_data defaults size_only=false for 28B request");
  get_req.push_back(0);
  check(idroid::acm::parse_get_data(get_req.data(), get_req.size(), p_ctx, p_type, size_only) &&
            !size_only,
        "parse_get_data reads size_only=false when byte 28 is 0");
  get_req.back() = 1;
  check(idroid::acm::parse_get_data(get_req.data(), get_req.size(), p_ctx, p_type, size_only) &&
            size_only,
        "parse_get_data reads size_only=true when byte 28 is 1");
  check(!idroid::acm::parse_get_data(get_req.data(), 27, p_ctx, p_type, size_only),
        "parse_get_data rejects truncated request");

  // Built-in 32-byte nonce (type 13) and 28-byte pool info (env var 69).
  uint8_t nonce_buf[idroid::acm::kNonceSize] = {};
  uint32_t nonce_len = 0;
  check(table.get_data(id_src, idroid::acm::kDataTypeNonce, nonce_buf, sizeof nonce_buf,
                       nonce_len) == idroid::acm::LookupResult::kFound &&
            nonce_len == idroid::acm::kNonceSize,
        "context provides 32-byte nonce for data type 13");
  uint8_t pool_buf[idroid::acm::kPoolInfoSize] = {};
  idroid::acm::fill_pool_info(pool_buf, 7);
  uint16_t w0 = 0, w1 = 0, w3 = 0, w4 = 99;
  memcpy(&w0, pool_buf + 0, 2);
  memcpy(&w1, pool_buf + 2, 2);
  memcpy(&w3, pool_buf + 6, 2);
  memcpy(&w4, pool_buf + 8, 2);
  check(w0 == 128 && w1 == 128 && w3 == 7 && w4 == 0,
        "fill_pool_info encodes capacities and used counts in 28-byte layout");

  check(idroid::acm::parse_context_type(get_req.data(), 28, p_ctx, p_type) &&
            !memcmp(p_ctx, id_src, 16) && p_type == 77,
        "parse_context_type parses 0x04 requests");
  check(!idroid::acm::parse_context_type(get_req.data(), 27, p_ctx, p_type),
        "parse_context_type rejects truncated request");

  std::vector<uint8_t> copy_req = {'D', 'R', 'C', 'S', 0x35, 0, 0, 2};
  add(copy_req, 1);
  copy_req.insert(copy_req.end(), id_src, id_src + 16);
  copy_req.insert(copy_req.end(), id_dst, id_dst + 16);
  add(copy_req, 77);
  add(copy_req, 0);
  const uint8_t* p_src = nullptr;
  const uint8_t* p_dst = nullptr;
  check(idroid::acm::parse_copy_data(copy_req.data(), copy_req.size(), p_src, p_dst, p_type) &&
            !memcmp(p_src, id_src, 16) && !memcmp(p_dst, id_dst, 16) && p_type == 77,
        "parse_copy_data parses src, dst, and type");
  check(!idroid::acm::parse_copy_data(copy_req.data(), 51, p_src, p_dst, p_type),
        "parse_copy_data rejects truncated request");
  table.copy_data(id_src, id_dst, 77);
  memset(out_buf, 0, sizeof out_buf);
  check(table.get_data(id_dst, 77, out_buf, sizeof out_buf, out_len) ==
                idroid::acm::LookupResult::kFound &&
            out_len == sizeof payload && !memcmp(out_buf, payload, sizeof payload),
        "copy_data duplicates item to destination context");
  table.set_data(id_dst, 77, nullptr, 0);
  check(table.get_data(id_dst, 77, out_buf, sizeof out_buf, out_len) ==
            idroid::acm::LookupResult::kNotFound,
        "set_data with zero length deletes item");

  // Environment variable 0x2c / 0x19.
  const uint8_t env_val[4] = {1, 2, 3, 4};
  std::vector<uint8_t> env_set = {'D', 'R', 'C', 'S', 0x2c, 0, 0, 2};
  add(env_set, 42);
  add(env_set, 2);
  add(env_set, sizeof env_val);
  env_set.resize(52, 0);
  env_set.insert(env_set.end(), env_val, env_val + sizeof env_val);
  uint32_t var_id = 0;
  check(idroid::acm::parse_set_env(env_set.data(), env_set.size(), var_id, p_data, p_len) &&
            var_id == 42 && p_len == sizeof env_val && !memcmp(p_data, env_val, sizeof env_val),
        "parse_set_env parses var_id, len, and data");
  check(!idroid::acm::parse_set_env(env_set.data(), 51, var_id, p_data, p_len),
        "parse_set_env rejects truncated header");
  check(!idroid::acm::parse_set_env(env_set.data(), 54, var_id, p_data, p_len),
        "parse_set_env rejects truncated payload");
  uint32_t parsed_var = 0;
  const auto env_get = env_var(42);
  check(idroid::acm::parse_env_id(env_get.data(), env_get.size(), parsed_var) && parsed_var == 42,
        "parse_env_id reads var_id");
  check(!idroid::acm::parse_env_id(env_get.data(), 11, parsed_var),
        "parse_env_id rejects truncated request");
  table.set_env(42, env_val, sizeof env_val);
  memset(out_buf, 0, sizeof out_buf);
  check(table.get_env(42, out_buf, 2, out_len) == idroid::acm::LookupResult::kNoSpace &&
            out_len == sizeof env_val,
        "get_env reports kNoSpace when buffer is too small");
  check(table.get_env(42, out_buf, sizeof out_buf, out_len) == idroid::acm::LookupResult::kFound &&
            out_len == sizeof env_val && !memcmp(out_buf, env_val, sizeof env_val),
        "get_env returns stored bytes");
  table.set_env(42, nullptr, 0);
  check(table.get_env(42, out_buf, sizeof out_buf, out_len) == idroid::acm::LookupResult::kNotFound,
        "set_env with zero length removes env variable");
  // External-form lookup (0x12 / 0x25)
  using namespace idroid::acm;
  std::vector<uint8_t> ext = {'D', 'R', 'C', 'S', 0x12, 0, 0, 2};
  ext.resize(24, 0);
  bool non_zero = true;
  check(!external_form_request(nullptr, 24, non_zero), "null external form rejected");
  check(external_form_request(ext.data(), ext.size(), non_zero) && !non_zero,
        "all-zero external form reported as zero");
  ext[15] = 0x42;
  check(external_form_request(ext.data(), ext.size(), non_zero) && non_zero,
        "non-zero 16-byte external form accepted");
  check(!external_form_request(ext.data(), 23, non_zero) &&
            !external_form_request(ext.data(), 25, non_zero),
        "wrong-length external form rejected");

  // VerifyAclConstraint (0x0b) and VerifyAclConstraintForOperation (0x20)
  const std::vector<uint8_t> der_true = {0x01, 0x01, 0xff};
  const std::vector<uint8_t> der_true_01 = {0x01, 0x01, 0x01};
  const std::vector<uint8_t> der_false = {0x01, 0x01, 0x00};
  // {"cup": true}, {"cbio": {}}, {"cuse": true}
  const std::vector<uint8_t> der_passcode = {0x31, 0x0a, 0x30, 0x08, 0x0c, 0x03,
                                             'c',  'u',  'p',  0x01, 0x01, 0xff};
  const std::vector<uint8_t> der_bio = {0x31, 0x0a, 0x30, 0x08, 0x0c, 0x04,
                                        'c',  'b',  'i',  'o',  0x31, 0x00};
  const std::vector<uint8_t> der_presence = {0x31, 0x0b, 0x30, 0x09, 0x0c, 0x04,
                                             'c',  'u',  's',  'e',  0x01, 0x01, 0xff};
  const std::vector<uint8_t> op_encrypt = {'o', 'e'};
  const std::vector<uint8_t> op_empty = {};

  auto r_true_b = acl_request(0x0b, der_true);
  auto r_true_20 = acl_request(0x20, der_true, &op_encrypt, {4, 0});
  auto r_true_01 = acl_request(0x20, der_true_01, &op_encrypt);
  auto r_true_empty_op = acl_request(0x20, der_true, &op_empty);
  check(verify_acl_constraint(r_true_b.data(), r_true_b.size(), false) == AclVerdict::kSatisfied,
        "0x0b DER true constraint is satisfied");
  check(verify_acl_constraint(r_true_20.data(), r_true_20.size(), true) == AclVerdict::kSatisfied,
        "0x20 DER true constraint with op and params is satisfied");
  check(verify_acl_constraint(r_true_01.data(), r_true_01.size(), true) == AclVerdict::kSatisfied,
        "0x20 Security der_encode_boolean true (0x01) is satisfied");
  check(verify_acl_constraint(r_true_empty_op.data(), r_true_empty_op.size(), true) ==
            AclVerdict::kSatisfied,
        "0x20 DER true constraint with empty op is satisfied");

  auto r_false = acl_request(0x20, der_false, &op_encrypt);
  check(verify_acl_constraint(r_false.data(), r_false.size(), true) ==
            AclVerdict::kUnsatisfiedDenied,
        "DER false constraint is denied");

  auto r_cup = acl_request(0x20, der_passcode, &op_encrypt);
  auto r_bio = acl_request(0x0b, der_bio);
  auto r_cuse = acl_request(0x20, der_presence, &op_encrypt);
  check(verify_acl_constraint(r_cup.data(), r_cup.size(), true) ==
            AclVerdict::kUnsatisfiedPasscode,
        "passcode dict constraint returns unsatisfied passcode");
  check(verify_acl_constraint(r_bio.data(), r_bio.size(), false) ==
            AclVerdict::kUnsatisfiedPasscode,
        "biometry dict constraint returns unsatisfied passcode");
  check(verify_acl_constraint(r_cuse.data(), r_cuse.size(), true) ==
            AclVerdict::kUnsatisfiedPasscode,
        "user presence dict constraint returns unsatisfied passcode");

  std::vector<uint8_t> der_long_set = {0x31, 0x81, 0x80};
  der_long_set.resize(3 + 0x80, 0);
  auto r_long_set = acl_request(0x0b, der_long_set);
  check(verify_acl_constraint(r_long_set.data(), r_long_set.size(), false) ==
            AclVerdict::kUnsatisfiedPasscode,
        "long-form DER SET constraint returns unsatisfied passcode");

  bool all_trunc_bad = true;
  for (size_t sz = 0; sz < r_true_20.size(); ++sz)
    all_trunc_bad =
        all_trunc_bad && verify_acl_constraint(r_true_20.data(), sz, true) == AclVerdict::kInvalid;
  check(all_trunc_bad, "every truncated 0x20 request is rejected");

  check(verify_acl_constraint(nullptr, 64, false) == AclVerdict::kInvalid,
        "null ACL request rejected");

  auto r_trail = r_true_b;
  r_trail.push_back(0);
  check(verify_acl_constraint(r_trail.data(), r_trail.size(), false) == AclVerdict::kInvalid,
        "trailing bytes on 0x0b request rejected");

  auto r_bad_bool = acl_request(0x0b, {0x01, 0x01, 0x02});
  check(verify_acl_constraint(r_bad_bool.data(), r_bad_bool.size(), false) == AclVerdict::kInvalid,
        "invalid DER boolean byte rejected");

  auto r_bad_der = acl_request(0x0b, {0x31, 0x81, 0x02, 0x00, 0x00});
  check(verify_acl_constraint(r_bad_der.data(), r_bad_der.size(), false) == AclVerdict::kInvalid,
        "non-minimal DER length in constraint rejected");

  auto r_indef_der = acl_request(0x0b, {0x31, 0x80, 0x00, 0x00});
  check(verify_acl_constraint(r_indef_der.data(), r_indef_der.size(), false) == AclVerdict::kInvalid,
        "indefinite DER length in constraint rejected");

  auto r_overflow_param = acl_request(0x0b, der_true, nullptr, {4});
  memset(r_overflow_param.data() + r_overflow_param.size() - 8, 0xff, 4);
  check(verify_acl_constraint(r_overflow_param.data(), r_overflow_param.size(), false) ==
            AclVerdict::kInvalid,
        "overflowing parameter length rejected");

  check(sizeof kSatisfiedEmpty == 20 && kSatisfiedEmpty[0] == 1 && kSatisfiedEmpty[1] == 6 &&
            kSatisfiedEmpty[2] == 2 && kSatisfiedEmpty[4] == 0,
        "kSatisfiedEmpty carries 20-byte satisfied leaf requirement");
  check(sizeof kUnsatisfiedEmpty == 20 && kUnsatisfiedEmpty[0] == 0 && kUnsatisfiedEmpty[1] == 6 &&
            kUnsatisfiedEmpty[2] == 1 && kUnsatisfiedEmpty[4] == 0,
        "kUnsatisfiedEmpty carries 20-byte unsatisfied leaf requirement");
  password_primitives();
  password_records();
  password_sheet();
  if (failures) {
    fprintf(stderr, "acmtest: %d failed\n", failures);
    return 1;
  }
  printf("acmtest: all ok\n");
}
