#include "nexora/tls/tls_session.hpp"

#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <source_location>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failed = 0;

void Check(bool ok, const std::source_location where = std::source_location::current()) {
  if (ok) return;
  std::fprintf(stderr, "FAIL %s:%u\n", where.file_name(), static_cast<unsigned>(where.line()));
  ++g_failed;
}

struct Identity {
  std::string cert_pem;
  std::string key_pem;
};

struct BioDel {
  void operator()(BIO* bio) const noexcept {
    if (bio != nullptr) BIO_free(bio);
  }
};
struct X509Del {
  void operator()(X509* cert) const noexcept {
    if (cert != nullptr) X509_free(cert);
  }
};
struct PkeyDel {
  void operator()(EVP_PKEY* key) const noexcept {
    if (key != nullptr) EVP_PKEY_free(key);
  }
};

std::string BioText(BIO* bio) {
  BUF_MEM* mem = nullptr;
  BIO_get_mem_ptr(bio, &mem);
  if (mem == nullptr || mem->data == nullptr) return {};
  return {mem->data, mem->length};
}

bool AddExt(X509* cert, int nid, const char* value) {
  X509_EXTENSION* extension = X509V3_EXT_nconf_nid(nullptr, nullptr, nid, value);
  if (extension == nullptr) return false;
  const int added = X509_add_ext(cert, extension, -1);
  X509_EXTENSION_free(extension);
  return added == 1;
}

bool RestrictDns(X509* cert) {
  // DER NameConstraints with one permitted DNS subtree.
  constexpr char der[] = "\x30\x13\xa0\x11\x30\x0f\x82\x0d.allowed.test";
  bssl::UniquePtr<ASN1_OCTET_STRING> value(ASN1_OCTET_STRING_new());
  if (!value || !ASN1_STRING_set(value.get(), der, sizeof(der) - 1)) return false;
  bssl::UniquePtr<X509_EXTENSION> ext(X509_EXTENSION_create_by_NID(nullptr, NID_name_constraints, 1, value.get()));
  return ext && X509_add_ext(cert, ext.get(), -1) == 1;
}

Identity Mint(const char* common_name, const char* san, int bits = 0, const EVP_MD* digest = EVP_sha256(),
              const Identity* issuer = nullptr, bool ca = false, bool pss = false, bool expired = false) {
  Identity out;
  EVP_PKEY_CTX* params = EVP_PKEY_CTX_new_id(bits ? EVP_PKEY_RSA : EVP_PKEY_EC, nullptr);
  if (params == nullptr || EVP_PKEY_keygen_init(params) != 1 ||
      (bits ? EVP_PKEY_CTX_set_rsa_keygen_bits(params, bits)
            : EVP_PKEY_CTX_set_ec_paramgen_curve_nid(params, NID_X9_62_prime256v1)) != 1) {
    EVP_PKEY_CTX_free(params);
    return out;
  }
  EVP_PKEY* raw_key = nullptr;
  if (EVP_PKEY_keygen(params, &raw_key) != 1) {
    EVP_PKEY_CTX_free(params);
    return out;
  }
  EVP_PKEY_CTX_free(params);
  std::unique_ptr<EVP_PKEY, PkeyDel> key(raw_key);
  std::unique_ptr<X509, X509Del> cert(X509_new());
  if (!cert) return out;
  X509* raw = cert.get();
  if (X509_set_version(raw, 2) != 1 || ASN1_INTEGER_set(X509_get_serialNumber(raw), 7) != 1 ||
      X509_gmtime_adj(X509_getm_notBefore(raw), -60) == nullptr ||
      X509_gmtime_adj(X509_getm_notAfter(raw), expired ? -30L : 31536000L) == nullptr || X509_set_pubkey(raw, key.get()) != 1) {
    return out;
  }
  auto issuer_cert_bio = nexora::detail::MemBio(issuer ? std::string_view(issuer->cert_pem) : "");
  auto issuer_key_bio = nexora::detail::MemBio(issuer ? std::string_view(issuer->key_pem) : "");
  bssl::UniquePtr<X509> parent(issuer ? PEM_read_bio_X509(issuer_cert_bio.get(), nullptr, nullptr, nullptr) : nullptr);
  bssl::UniquePtr<EVP_PKEY> signer(issuer ? PEM_read_bio_PrivateKey(issuer_key_bio.get(), nullptr, nullptr, nullptr) : nullptr);
  if (issuer && (!parent || !signer)) return out;
  X509_NAME* name = X509_get_subject_name(raw);
  if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0) !=
          1 ||
      X509_set_issuer_name(raw, parent ? X509_get_subject_name(parent.get()) : name) != 1 ||
      (san && !AddExt(raw, NID_subject_alt_name, san)) ||
      !AddExt(raw, NID_basic_constraints, ca ? "critical,CA:TRUE" : "critical,CA:FALSE") ||
      !AddExt(raw, NID_key_usage, ca ? "critical,keyCertSign" : "critical,digitalSignature") ||
      !(ca ? (!issuer || RestrictDns(raw)) : AddExt(raw, NID_ext_key_usage, "serverAuth,clientAuth"))) {
    return out;
  }
  auto* signing_key = signer ? signer.get() : key.get();
  if (pss) {
    bssl::UniquePtr<EVP_MD_CTX> ctx(EVP_MD_CTX_new());
    EVP_PKEY_CTX* pk = nullptr;
    if (!ctx || !EVP_DigestSignInit(ctx.get(), &pk, digest, nullptr, signing_key) ||
        EVP_PKEY_CTX_set_rsa_padding(pk, RSA_PKCS1_PSS_PADDING) != 1 || EVP_PKEY_CTX_set_rsa_pss_saltlen(pk, -1) != 1 ||
        X509_sign_ctx(raw, ctx.get()) <= 0)
      return out;
  } else if (X509_sign(raw, signing_key, digest) <= 0)
    return out;
  std::unique_ptr<BIO, BioDel> cert_bio(BIO_new(BIO_s_mem()));
  std::unique_ptr<BIO, BioDel> key_bio(BIO_new(BIO_s_mem()));
  if (!cert_bio || !key_bio || PEM_write_bio_X509(cert_bio.get(), raw) != 1 ||
      PEM_write_bio_PrivateKey(key_bio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    return out;
  }
  out.cert_pem = BioText(cert_bio.get());
  out.key_pem = BioText(key_bio.get());
  return out;
}

using Session = nexora::TlsSession;

nexora::Result<void> Transfer(Session& src, Session& dst, std::size_t fragment) {
  std::array<std::uint8_t, 32768> buf{};
  for (;;) {
    auto taken = src.TakeCiphertext(buf);
    if (!taken) return std::unexpected(taken.error());
    if (*taken == 0) return {};
    std::size_t off = 0;
    while (off < *taken) {
      const std::size_t chunk = std::min(fragment, *taken - off);
      auto fed = dst.FeedCiphertext(std::span<const std::uint8_t>(buf.data() + off, chunk));
      if (!fed) return std::unexpected(fed.error());
      if (*fed != chunk) return std::unexpected(nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsIoError));
      off += chunk;
    }
  }
}

nexora::Result<void> Pump(Session& client, Session& server, std::size_t fragment) {
  for (int round = 0; round < 48; ++round) {
    if (auto sent = Transfer(client, server, fragment); !sent) return sent;
    if (auto sent = Transfer(server, client, fragment); !sent) return sent;
    if (client.IsHandshakeComplete() && server.IsHandshakeComplete() && !client.HasPendingCiphertextOut() &&
        !server.HasPendingCiphertextOut()) {
      return {};
    }
  }
  if (client.IsHandshakeComplete() && server.IsHandshakeComplete()) return {};
  return std::unexpected(nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsHandshakeFailed));
}

nexora::Result<std::vector<std::uint8_t>> ReadAll(Session& session, std::size_t expect) {
  std::vector<std::uint8_t> out(expect);
  std::size_t got = 0;
  for (int spin = 0; spin < 8 && got < expect; ++spin) {
    auto read = session.ReadPlaintext(std::span<std::uint8_t>(out.data() + got, expect - got));
    if (!read) return std::unexpected(read.error());
    if (*read == 0) break;
    got += *read;
  }
  if (got != expect) return std::unexpected(nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsIoError));
  return out;
}

void Exchange(Session& client, Session& server, std::span<const std::uint8_t> payload, std::size_t fragment) {
  std::size_t off = 0;
  while (off < payload.size()) {
    auto wrote = client.WritePlaintext(payload.subspan(off));
    Check(wrote.has_value());
    if (!wrote || *wrote == 0) return;
    off += *wrote;
    Check(Pump(client, server, fragment).has_value());
  }
  auto got = ReadAll(server, payload.size());
  Check(got.has_value());
  if (got) Check(std::memcmp(got->data(), payload.data(), payload.size()) == 0);
}

void HandshakeFragmented() {
  auto server_cfg = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto client_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(server_cfg.has_value() && client_cfg.has_value());
  if (!server_cfg || !client_cfg) return;
  constexpr std::array<nexora::AlpnProtocol, 1> alpn{nexora::AlpnProtocol::kHttp11};
  Check(server_cfg->SetAlpn(alpn).has_value());
  Check(client_cfg->SetAlpn(alpn).has_value());
  auto client = Session::CreateClient(*client_cfg, "localhost");
  auto server = Session::CreateServer(*server_cfg);
  Check(client.has_value() && server.has_value());
  if (!client || !server) return;
  Check(Pump(*client, *server, 1).has_value());
  Check(client->IsHandshakeComplete() && server->IsHandshakeComplete());
  Check(client->NegotiatedAlpn() == nexora::AlpnProtocol::kHttp11);
  constexpr std::array<std::uint8_t, 6> payload{1, 2, 3, 4, 5, 9};
  Exchange(*client, *server, payload, 1);
}

void HandshakeCoalesced() {
  const Identity id = Mint("localhost", "DNS:localhost,IP:127.0.0.1");
  Check(!id.cert_pem.empty());
  auto server_cfg = nexora::TlsServerConfig::FromPem(id.cert_pem, id.key_pem);
  auto client_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(server_cfg && client_cfg);
  if (!server_cfg || !client_cfg) return;
  constexpr std::array<nexora::AlpnProtocol, 2> alpn{nexora::AlpnProtocol::kHttp2, nexora::AlpnProtocol::kHttp11};
  Check(server_cfg->SetAlpn(alpn).has_value());
  auto client = Session::CreateClient(*client_cfg, "localhost");
  auto server = Session::CreateServer(*server_cfg);
  Check(client && server);
  if (!client || !server) return;
  Check(Pump(*client, *server, 4096).has_value());
  Check(client->NegotiatedAlpn() == nexora::AlpnProtocol::kHttp2);
  std::vector<std::uint8_t> payload(20000);
  for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i % 251);
  Exchange(*client, *server, payload, payload.size());
}

void AlertBeforeCertificate() {
  for (bool verify : {true, false}) {
    auto config = verify ? nexora::TlsClientConfig::CreateDefault() : nexora::TlsClientConfig::CreateInsecureForTest();
    Check(config.has_value());
    if (!config) return;
    for (auto alert : std::array<std::uint8_t, 2>{40, 120}) {
      auto session = Session::CreateClient(*config, "localhost");
      Check(session.has_value());
      if (!session) return;
      const std::array<std::uint8_t, 7> record{21, 3, 3, 0, 2, 2, alert};
      auto result = session->FeedCiphertext(record);
      Check(!result && result.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsHandshakeFailed));
    }
  }
}

void MutualAuth() {
  const Identity server_id = Mint("localhost", "DNS:localhost");
  const Identity client_id = Mint("client", "DNS:client.local");
  Check(!server_id.cert_pem.empty() && !client_id.cert_pem.empty());
  auto server_cfg = nexora::TlsServerConfig::FromPemWithClientAuth(server_id.cert_pem, server_id.key_pem, client_id.cert_pem);
  auto client_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(server_cfg && client_cfg);
  if (!server_cfg || !client_cfg) return;
  Check(client_cfg->SetCaCertPem(server_id.cert_pem).has_value());
  Check(client_cfg->SetClientIdentityPem(client_id.cert_pem, client_id.key_pem).has_value());
  auto client = Session::CreateClient(*client_cfg, "localhost");
  auto server = Session::CreateServer(*server_cfg);
  Check(client && server);
  if (!client || !server) return;
  Check(Pump(*client, *server, 64).has_value());
  Check(client->IsHandshakeComplete() && server->IsHandshakeComplete());

  auto bare = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(bare.has_value());
  if (!bare) return;
  auto rejected = Session::CreateClient(*bare, "localhost");
  auto server2 = Session::CreateServer(*server_cfg);
  Check(rejected && server2);
  if (!rejected || !server2) return;
  auto pumped = Pump(*rejected, *server2, 128);
  Check(!pumped.has_value());
  Check(!pumped && pumped.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsHandshakeFailed));
  const auto unknown = Mint("other", "DNS:unknown");
  Check(bare->SetClientIdentityPem(unknown.cert_pem, unknown.key_pem).has_value());
  auto wrong = Session::CreateClient(*bare, "localhost");
  auto verifier = Session::CreateServer(*server_cfg);
  Check(wrong && verifier);
  if (!wrong || !verifier) return;
  auto failed = Pump(*wrong, *verifier, 128);
  Check(!failed && failed.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsVerifyFailed));
}

void AlpnSelection() {
  const Identity id = Mint("localhost", "DNS:localhost");
  auto prefer = [&](nexora::AlpnProtocol server_proto, nexora::AlpnProtocol expect) {
    auto server_cfg = nexora::TlsServerConfig::FromPem(id.cert_pem, id.key_pem);
    auto client_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
    Check(server_cfg && client_cfg);
    if (!server_cfg || !client_cfg) return;
    const std::array<nexora::AlpnProtocol, 1> server_list{server_proto};
    Check(server_cfg->SetAlpn(server_list).has_value());
    auto client = Session::CreateClient(*client_cfg, "localhost");
    auto server = Session::CreateServer(*server_cfg);
    Check(client && server);
    if (!client || !server) return;
    Check(Pump(*client, *server, 200).has_value());
    Check(client->NegotiatedAlpn() == expect);
    Check(server->NegotiatedAlpn() == expect);
  };
  prefer(nexora::AlpnProtocol::kHttp2, nexora::AlpnProtocol::kHttp2);
  prefer(nexora::AlpnProtocol::kHttp11, nexora::AlpnProtocol::kHttp11);

  auto server_cfg = nexora::TlsServerConfig::FromPem(id.cert_pem, id.key_pem);
  auto client_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(server_cfg && client_cfg);
  if (!server_cfg || !client_cfg) return;
  constexpr std::array<nexora::AlpnProtocol, 1> server_only{nexora::AlpnProtocol::kHttp11};
  constexpr std::array<nexora::AlpnProtocol, 1> client_only{nexora::AlpnProtocol::kHttp2};
  using Protocol = nexora::AlpnProtocol;
  constexpr std::array both{Protocol::kHttp2, Protocol::kHttp11};
  Check(server_cfg->SetAlpn(both).has_value());
  Check(client_cfg->SetAlpn(both).has_value());
  auto invalid = Session::CreateClient(*client_cfg, "localhost", std::array{Protocol::kNone});
  Check(!invalid && invalid.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsConfigError));
  for (bool override_only : {true, false}) {
    auto c = override_only ? Session::CreateClient(*client_cfg, "localhost", server_only)
                           : Session::CreateClient(*client_cfg, "localhost");
    auto peer = Session::CreateServer(*server_cfg);
    Check(c && peer && Pump(*c, *peer, 200));
    Check(c && c->NegotiatedAlpn() == (override_only ? Protocol::kHttp11 : Protocol::kHttp2));
  }
  Check(server_cfg->SetAlpn(server_only).has_value());
  Check(client_cfg->SetAlpn(client_only).has_value());
  auto client = Session::CreateClient(*client_cfg, "localhost");
  auto server = Session::CreateServer(*server_cfg);
  Check(client && server);
  if (!client || !server) return;
  Check(!Pump(*client, *server, 50).has_value());
}

void CloseNotifyDrains() {
  auto server_cfg = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto client_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(server_cfg && client_cfg);
  if (!server_cfg || !client_cfg) return;
  auto client = Session::CreateClient(*client_cfg, "localhost.");
  auto server = Session::CreateServer(*server_cfg);
  Check(client && server);
  if (!client || !server) return;
  Check(Pump(*client, *server, 7).has_value());
  Check(!server->IsPeerClosed());
  constexpr std::array<std::uint8_t, 4> payload{'p', 'i', 'n', 'g'};
  Exchange(*client, *server, payload, 3);
  Check(!server->IsPeerClosed());
  Check(client->SendCloseNotify().has_value());
  Check(client->SendCloseNotify().has_value());
  auto again = client->WritePlaintext(payload);
  Check(!again && again.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsClosed));
  Check(Pump(*client, *server, 5).has_value());
  std::array<std::uint8_t, 8> extra{};
  Check(server->IsPeerClosed());
  auto drained = server->ReadPlaintext(extra);
  Check(drained && *drained == 0);
  Check(server->SendCloseNotify().has_value());
  Check(Pump(*client, *server, 5).has_value());
  auto client_eof = client->ReadPlaintext(extra);
  Check(client_eof && *client_eof == 0);
  Check(server->IsPeerClosed() && client->IsPeerClosed());
}

void RejectUntrustedAndName() {
  const Identity server_id = Mint("localhost", "DNS:localhost,IP:127.0.0.1");
  const Identity other = Mint("other", "DNS:other.example");
  Check(!server_id.cert_pem.empty() && !other.cert_pem.empty());
  auto server_cfg = nexora::TlsServerConfig::FromPem(server_id.cert_pem, server_id.key_pem);
  auto untrusted = nexora::TlsClientConfig::CreateDefault();
  Check(server_cfg && untrusted);
  if (!server_cfg || !untrusted) return;
  Check(untrusted->SetCaCertPem(other.cert_pem).has_value());
  Check(untrusted->SetAlpn({}).has_value());
  auto bad_client = Session::CreateClient(*untrusted, "localhost");
  auto server = Session::CreateServer(*server_cfg);
  Check(bad_client && server);
  if (!bad_client || !server) return;
  auto untrusted_pump = Pump(*bad_client, *server, 90);
  Check(!untrusted_pump);
  if (!untrusted_pump) {
    Check(untrusted_pump.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsVerifyFailed));
  }

  auto trusted = nexora::TlsClientConfig::CreateDefault();
  Check(trusted.has_value());
  if (!trusted) return;
  Check(trusted->SetCaCertPem(server_id.cert_pem).has_value());
  Check(trusted->SetAlpn({}).has_value());
  auto mismatch = Session::CreateClient(*trusted, "wrong.example");
  auto server_b = Session::CreateServer(*server_cfg);
  Check(mismatch && server_b);
  if (!mismatch || !server_b) return;
  auto mismatch_pump = Pump(*mismatch, *server_b, 40);
  Check(!mismatch_pump);
  if (!mismatch_pump) {
    Check(mismatch_pump.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsVerifyFailed));
  }

  auto ip_client = Session::CreateClient(*trusted, "127.0.0.1");
  auto server_c = Session::CreateServer(*server_cfg);
  Check(ip_client && server_c);
  if (!ip_client || !server_c) return;
  Check(Pump(*ip_client, *server_c, 33).has_value());
  Check(ip_client->IsHandshakeComplete());

  auto bad_name = Session::CreateClient(*trusted, "bad..name");
  Check(!bad_name);
  if (!bad_name) Check(bad_name.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kInvalidArgument));
  auto empty_pem = nexora::TlsServerConfig::FromPem("", "");
  Check(!empty_pem);
}

bool Trusted(const Identity& id, nexora::TlsClientConfig& cfg, std::string_view name) {
  auto sc = nexora::TlsServerConfig::FromPem(id.cert_pem, id.key_pem);
  Check(sc.has_value());
  if (!sc) return false;
  auto c = Session::CreateClient(cfg, name);
  auto server = Session::CreateServer(*sc);
  Check(c && server);
  if (!c || !server) return false;
  auto result = Pump(*c, *server, 31);
  if (!result) Check(result.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsVerifyFailed));
  return result.has_value();
}

void TrustPolicy() {
  auto cfg = nexora::TlsClientConfig::CreateDefault();
  Check(cfg.has_value());
  if (!cfg) return;
  Check(cfg->SetAlpn({}).has_value());
  const auto id = Mint("host", "DNS:host,IP:::1");
  const auto other = Mint("other", "DNS:other");
  Check(cfg->SetCaCertPem(id.cert_pem + id.cert_pem).has_value());
  for (auto tail : {"garbage", "-----BEGIN CERTIFICATE-----\ninvalid\n"}) {
    Check(!cfg->SetCaCertPem(other.cert_pem + tail));
    Check(!nexora::TlsServerConfig::FromPem(id.cert_pem + tail, id.key_pem));
    Check(!nexora::TlsServerConfig::FromPem(id.cert_pem, id.key_pem + tail));
  }
  Check(Trusted(id, *cfg, "host."));
  Check(Trusted(id, *cfg, "[::1]"));
  Check(!Trusted(other, *cfg, "other"));
  Check(cfg->SetCaCertPem(other.cert_pem).has_value());
  Check(!Trusted(id, *cfg, "host"));
  for (auto name : {"x-.test", "127.0.0.1.", "[::1", "::1]", "[::1].", "[127.0.0.1]", "[host]", "::1.", "999.1.1.1"})
    Check(!Session::CreateClient(*cfg, name));
  for (const auto& bad : {Mint("host", "DNS:host", 1024), Mint("host", "DNS:host", 2048, EVP_sha1()),
                          Mint("host", "DNS:host", 2048, EVP_sha1(), nullptr, false, true)}) {
    Check(cfg->SetCaCertPem(bad.cert_pem).has_value());
    Check(!Trusted(bad, *cfg, "host"));
  }
  const auto expired = Mint("host", "DNS:host", 0, EVP_sha256(), nullptr, false, false, true);
  Check(cfg->SetCaCertPem(expired.cert_pem).has_value());
  Check(!Trusted(expired, *cfg, "host"));
  auto wildcard = Mint("host", "DNS:h*.test.org");
  Check(cfg->SetCaCertPem(wildcard.cert_pem).has_value());
  Check(!Trusted(wildcard, *cfg, "host.test.org"));
}

void AnchorPolicy() {
  auto cfg = nexora::TlsClientConfig::CreateDefault();
  Check(cfg.has_value());
  if (!cfg) return;
  Check(cfg->SetAlpn({}).has_value());
  const auto verify = [&](const Identity& root, const EVP_MD* digest, bool expected) {
    auto leaf = Mint("host", "DNS:host", 0, digest, &root);
    Check(cfg->SetCaCertPem(root.cert_pem).has_value());
    Check(Trusted(leaf, *cfg, "host") == expected);
  };
  verify(Mint("Legacy", nullptr, 2048, EVP_sha1(), nullptr, true), EVP_sha256(), true);
  verify(Mint("Weak", nullptr, 1024, EVP_sha256(), nullptr, true), EVP_sha256(), false);
  verify(Mint("Current", nullptr, 2048, EVP_sha256(), nullptr, true), EVP_sha1(), false);
  auto leaf = Mint("host", "DNS:host", 2048, EVP_sha1());
  Check(cfg->SetCaCertPem(leaf.cert_pem).has_value());
  Check(!Trusted(leaf, *cfg, "host"));
}

void AnnotatedPem() {
  const auto id = Mint("host", "DNS:host");
  const auto other = Mint("other", "DNS:other");
  auto cfg = nexora::TlsClientConfig::CreateDefault();
  Check(cfg.has_value());
  if (!cfg) return;
  Check(cfg->SetAlpn({}).has_value());
  const std::string cert = "subject=CN = host\nissuer=CN = host\n" + id.cert_pem;
  const std::string params = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n";
  Check(cfg->SetCaCertPem("# CA bundle\nOther\n=====\n" + other.cert_pem + cert).has_value());
  Check(Trusted(id, *cfg, "host"));
  Check(Trusted(other, *cfg, "other"));
  Check(nexora::TlsServerConfig::FromPem(cert, "Key attributes\n" + params + id.key_pem).has_value());
  auto input = nexora::detail::MemBio(id.key_pem);
  bssl::UniquePtr<EVP_PKEY> key(PEM_read_bio_PrivateKey(input.get(), nullptr, nullptr, nullptr));
  bssl::UniquePtr<BIO> traditional(BIO_new(BIO_s_mem()));
  Check(key && traditional &&
        PEM_write_bio_PrivateKey_traditional(traditional.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1);
  if (!key || !traditional) return;
  Check(nexora::TlsServerConfig::FromPem(cert, params + BioText(traditional.get())).has_value());
  const std::string other_curve = "-----BEGIN EC PARAMETERS-----\nBgUrgQQAIg==\n-----END EC PARAMETERS-----\n";
  Check(!nexora::TlsServerConfig::FromPem(cert, other_curve + id.key_pem));
  Check(!cfg->SetCaCertPem(cert.substr(0, cert.size() - 1) + '\0'));
  for (const auto* broken : {"-----BEGIN CERTIFICATE-----\n", "-----END CERTIFICATE-----\n", "-----BEGIN CERTIFICATE----\n",
                             "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"}) {
    Check(!cfg->SetCaCertPem(other.cert_pem + broken + cert));
  }
  Check(!cfg->SetCaCertPem(cert + "# trailing text\n"));
  Check(!nexora::TlsServerConfig::FromPem(cert, params + id.key_pem + "garbage"));
  Check(!nexora::TlsServerConfig::FromPem(cert, "-----BEGIN EC PARAMETERS-----\n" + id.key_pem));
  Check(
      !nexora::TlsServerConfig::FromPem(cert, "-----BEGIN EC PARAMETERS-----\n!\n-----END EC PARAMETERS-----\n" + id.key_pem));
  Check(!nexora::TlsServerConfig::FromPem(cert, params + params + id.key_pem));
}

void AlternateIssuer() {
  const auto root = Mint("Root", nullptr, 0, EVP_sha256(), nullptr, true);
  Check(!root.cert_pem.empty());
  const auto wrong = Mint("Issuer", nullptr, 0, EVP_sha256(), &root, true);
  const auto right = Mint("Issuer", nullptr, 0, EVP_sha256(), &root, true);
  auto leaf = Mint("outside.test", "IP:127.0.0.1", 0, EVP_sha256(), &right);
  auto cfg = nexora::TlsClientConfig::CreateDefault();
  Check(cfg && !wrong.cert_pem.empty() && !right.cert_pem.empty());
  if (!cfg) return;
  Check(cfg->SetAlpn({}).has_value());
  Check(cfg->SetCaCertPem(right.cert_pem).has_value());
  Check(!Trusted(leaf, *cfg, "127.0.0.1"));
  Check(cfg->SetCaCertPem(root.cert_pem).has_value());
  leaf.cert_pem += wrong.cert_pem;
  Check(!Trusted(leaf, *cfg, "127.0.0.1"));
  leaf.cert_pem += right.cert_pem;
  Check(Trusted(leaf, *cfg, "127.0.0.1"));
  Check(!Trusted(leaf, *cfg, "127.0.0.2"));
  auto denied = Mint("outside.test", "DNS:outside.test", 0, EVP_sha256(), &right);
  denied.cert_pem += right.cert_pem;
  Check(!Trusted(denied, *cfg, "outside.test"));
}

void RecordBounds() {
  auto sc = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto cc = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(sc && cc);
  if (!sc || !cc) return;
  for (bool established : {false, true}) {
    auto server = Session::CreateServer(*sc);
    auto client = Session::CreateClient(*cc, "localhost");
    Check(server && client);
    if (!server || !client) return;
    if (established) {
      Check(Pump(*client, *server, 100).has_value());
      const std::array<std::uint8_t, 16384> maximum{};
      Exchange(*client, *server, maximum, 512);
    }
    const unsigned limit = established ? 16401U : 16640U;
    const std::array<std::uint8_t, 5> header{23, 3, 3, static_cast<std::uint8_t>((limit + 1U) >> 8),
                                             static_cast<std::uint8_t>(limit + 1U)};
    Check(!server->FeedCiphertext(header));
    Check(server->HasPendingCiphertextOut());
    if (established)
      Check(!Transfer(*server, *client, 1));
    else {
      std::array<std::uint8_t, 7> bytes{};
      Check(server->TakeCiphertext(bytes) == 7U);
      Check(bytes[0] == 21 && bytes[5] == 2 && bytes[6] == 22);
    }
  }
}

struct PemScratch {
  std::string dir;
  ~PemScratch() {
    if (dir.empty()) return;
    ::unlink((dir + "/cert.pem").c_str());
    ::unlink((dir + "/key.pem").c_str());
    ::unlink((dir + "/ca.pem").c_str());
    ::rmdir(dir.c_str());
  }
};

bool WriteNew(const std::string& path, std::string_view bytes) {
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  std::size_t off = 0;
  while (off < bytes.size()) {
    const ssize_t n = ::write(fd, bytes.data() + off, bytes.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  return ::close(fd) == 0;
}

void PemFilesLoad() {
  const Identity id = Mint("localhost", "DNS:localhost,IP:127.0.0.1");
  Check(!id.cert_pem.empty() && !id.key_pem.empty());
  const char* env = std::getenv("TMPDIR");
  std::string root = (env != nullptr && env[0] != '\0') ? std::string(env) : std::string("tmp");
  if (::mkdir(root.c_str(), 0700) != 0 && errno != EEXIST) {
    Check(false);
    return;
  }
  if (!root.empty() && root.back() != '/') root.push_back('/');
  std::string pattern = root + "nexora-pem-XXXXXX";
  std::vector<char> tmpl(pattern.begin(), pattern.end());
  tmpl.push_back('\0');
  if (::mkdtemp(tmpl.data()) == nullptr) {
    Check(false);
    return;
  }
  PemScratch scratch;
  scratch.dir = tmpl.data();
  auto missing = nexora::TlsServerConfig::FromPemFiles(scratch.dir + "/missing.pem", scratch.dir + "/key.pem");
  Check(!missing);
  Check(WriteNew(scratch.dir + "/cert.pem", id.cert_pem));
  Check(WriteNew(scratch.dir + "/key.pem", id.key_pem));
  Check(WriteNew(scratch.dir + "/ca.pem", id.cert_pem));

  auto server_cfg = nexora::TlsServerConfig::FromPemFiles(scratch.dir + "/cert.pem", scratch.dir + "/key.pem");
  auto client_cfg = nexora::TlsClientConfig::CreateDefault();
  Check(server_cfg && client_cfg);
  if (!server_cfg || !client_cfg) return;
  Check(client_cfg->SetCaCertFile(scratch.dir + "/ca.pem").has_value());
  auto client = Session::CreateClient(*client_cfg, "localhost");
  auto server = Session::CreateServer(*server_cfg);
  Check(client && server);
  if (!client || !server) return;
  Check(Pump(*client, *server, 128).has_value());
  Check(client->IsHandshakeComplete() && server->IsHandshakeComplete());

  auto mutual = nexora::TlsServerConfig::FromPemFilesWithClientAuth(scratch.dir + "/cert.pem", scratch.dir + "/key.pem",
                                                                    scratch.dir + "/ca.pem");
  auto identified = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(mutual && identified);
  if (!mutual || !identified) return;
  Check(identified->SetClientIdentityFiles(scratch.dir + "/cert.pem", scratch.dir + "/key.pem").has_value());
  auto authed = Session::CreateClient(*identified, "localhost");
  auto peer = Session::CreateServer(*mutual);
  Check(authed && peer);
  if (!authed || !peer) return;
  Check(Pump(*authed, *peer, 64).has_value());
}

void RequiredAlpnRejectsHttp11() {
  const Identity id = Mint("localhost", "DNS:localhost");
  Check(!id.cert_pem.empty());
  auto reject = [&](bool client_requires) {
    auto server_cfg = nexora::TlsServerConfig::FromPem(id.cert_pem, id.key_pem);
    auto client_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
    Check(server_cfg && client_cfg);
    if (!server_cfg || !client_cfg) return;
    constexpr std::array<nexora::AlpnProtocol, 1> http11{nexora::AlpnProtocol::kHttp11};
    if (client_requires) {
      Check(server_cfg->SetAlpn(http11).has_value());
      Check(client_cfg->SetRequiredAlpn(nexora::AlpnProtocol::kHttp2).has_value());
    } else {
      Check(client_cfg->SetAlpn(http11).has_value());
      Check(server_cfg->SetRequiredAlpn(nexora::AlpnProtocol::kHttp2).has_value());
    }
    auto client = Session::CreateClient(*client_cfg, "localhost");
    auto server = Session::CreateServer(*server_cfg);
    Check(client && server);
    if (!client || !server) return;
    auto pumped = Pump(*client, *server, 80);
    Check(!pumped);
    if (!pumped) Check(pumped.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsHandshakeFailed));
  };
  reject(true);
  reject(false);
}

void RequiredAlpnRejectsMissing() {
  for (const bool client_requires : {true, false}) {
    auto server_cfg = nexora::TlsServerConfig::SelfSignedForLocalhost();
    auto client_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
    Check(server_cfg && client_cfg);
    if (!server_cfg || !client_cfg) return;
    if (client_requires) {
      Check(client_cfg->SetRequiredAlpn(nexora::AlpnProtocol::kHttp2).has_value());
      Check(server_cfg->SetAlpn({}).has_value());
    } else {
      Check(server_cfg->SetRequiredAlpn(nexora::AlpnProtocol::kHttp2).has_value());
      Check(client_cfg->SetAlpn({}).has_value());
    }
    auto client = Session::CreateClient(*client_cfg, "localhost");
    auto server = Session::CreateServer(*server_cfg);
    Check(client && server);
    if (!client || !server) return;
    const auto pumped = Pump(*client, *server, 80);
    const auto expected = nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsHandshakeFailed);
    Check(!pumped && pumped.error() == expected);
    auto& requiring_peer = client_requires ? *client : *server;
    const auto completion = requiring_peer.DriveHandshake();
    Check(!completion && completion.error() == expected);
    Check(requiring_peer.NegotiatedAlpn() == nexora::AlpnProtocol::kNone);
  }
}

void RequiredAlpnMatchesAndClears() {
  auto server_cfg = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto client_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(server_cfg && client_cfg);
  if (!server_cfg || !client_cfg) return;
  Check(server_cfg->SetRequiredAlpn(nexora::AlpnProtocol::kHttp2).has_value());
  Check(client_cfg->SetRequiredAlpn(nexora::AlpnProtocol::kHttp2).has_value());
  auto client = Session::CreateClient(*client_cfg, "localhost");
  auto server = Session::CreateServer(*server_cfg);
  Check(client && server);
  if (!client || !server) return;
  Check(Pump(*client, *server, 80).has_value());
  Check(client->IsHandshakeComplete() && server->IsHandshakeComplete());
  Check(client->NegotiatedAlpn() == nexora::AlpnProtocol::kHttp2);
  Check(server->NegotiatedAlpn() == nexora::AlpnProtocol::kHttp2);

  Check(client_cfg->SetRequiredAlpn(nexora::AlpnProtocol::kNone).has_value());
  Check(server_cfg->SetRequiredAlpn(nexora::AlpnProtocol::kNone).has_value());
  Check(client_cfg->SetAlpn({}).has_value());
  Check(server_cfg->SetAlpn({}).has_value());
  auto cleared_client = Session::CreateClient(*client_cfg, "localhost");
  auto cleared_server = Session::CreateServer(*server_cfg);
  Check(cleared_client && cleared_server);
  if (!cleared_client || !cleared_server) return;
  Check(Pump(*cleared_client, *cleared_server, 80).has_value());
  Check(cleared_client->IsHandshakeComplete() && cleared_server->IsHandshakeComplete());
  Check(cleared_client->NegotiatedAlpn() == nexora::AlpnProtocol::kNone);
  Check(cleared_server->NegotiatedAlpn() == nexora::AlpnProtocol::kNone);
}

}  // namespace

int main() {
  AnchorPolicy();
  AnnotatedPem();
  AlternateIssuer();
  TrustPolicy();
  RecordBounds();
  HandshakeFragmented();
  HandshakeCoalesced();
  AlertBeforeCertificate();
  MutualAuth();
  AlpnSelection();
  CloseNotifyDrains();
  RejectUntrustedAndName();
  PemFilesLoad();
  RequiredAlpnRejectsHttp11();
  RequiredAlpnRejectsMissing();
  RequiredAlpnMatchesAndClears();
  if (g_failed != 0) {
    std::fprintf(stderr, "%d checks failed\n", g_failed);
    return 1;
  }
  return 0;
}
