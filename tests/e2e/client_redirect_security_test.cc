#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <memory>

#include "../../examples/support.hpp"

struct Redirect {
  std::string destination;
  std::uint16_t status{307};
  unsigned calls{0};
  nexora::Result<void> Call(nexora::RequestContext&, nexora::Request request, nexora::Responder responder) noexcept {
    ++calls;
    const auto owned = std::move(request);
    static_cast<void>(owned);
    auto response = nexora::Response::WithStatus(nexora::StatusCode{status});
    if (auto set = response.headers.Set("location", destination); !set) return set;
    return responder.Respond(std::move(response));
  }
};
struct Destination {
  unsigned calls{0};
  nexora::Result<void> Call(nexora::RequestContext&, nexora::Request request, nexora::Responder responder) noexcept {
    ++calls;
    const auto owned = std::move(request);
    const bool stripped =
        !owned.headers.Get("authorization") && !owned.headers.Get("cookie") && !owned.headers.Get("proxy-authorization");
    const bool retained = owned.method == nexora::Method::kPost && owned.body.AsStringView() == "retained body";
    return responder.Respond(
        nexora::Response::WithStatus((stripped && retained ? nexora::StatusCode{200} : nexora::StatusCode{400})));
  }
};

namespace {
struct PemIdentity {
  std::string cert;
  std::string key;
};

PemIdentity MintSelfSigned(const char* cn, const char* san) noexcept {
  PemIdentity out;
  struct BioDel {
    void operator()(BIO* b) const noexcept {
      if (b != nullptr) BIO_free(b);
    }
  };
  struct X509Del {
    void operator()(X509* c) const noexcept {
      if (c != nullptr) X509_free(c);
    }
  };
  struct PkeyDel {
    void operator()(EVP_PKEY* k) const noexcept {
      if (k != nullptr) EVP_PKEY_free(k);
    }
  };
  EVP_PKEY_CTX* params = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (params == nullptr || EVP_PKEY_keygen_init(params) != 1 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(params, NID_X9_62_prime256v1) != 1) {
    EVP_PKEY_CTX_free(params);
    return out;
  }
  EVP_PKEY* raw_key = nullptr;
  if (EVP_PKEY_keygen(params, &raw_key) != 1) {
    EVP_PKEY_CTX_free(params);
    return out;
  }
  EVP_PKEY_CTX_free(params);
  const std::unique_ptr<EVP_PKEY, PkeyDel> key(raw_key);
  const std::unique_ptr<X509, X509Del> cert(X509_new());
  if (!cert) return out;
  X509* raw = cert.get();
  if (X509_set_version(raw, 2) != 1 || ASN1_INTEGER_set(X509_get_serialNumber(raw), 11) != 1 ||
      X509_gmtime_adj(X509_getm_notBefore(raw), -60) == nullptr ||
      X509_gmtime_adj(X509_getm_notAfter(raw), 31536000L) == nullptr || X509_set_pubkey(raw, key.get()) != 1) {
    return out;
  }
  X509_NAME* name = X509_get_subject_name(raw);
  if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) != 1 ||
      X509_set_issuer_name(raw, name) != 1) {
    return out;
  }
  auto add_ext = [raw](int nid, const char* value) noexcept {
    X509_EXTENSION* ext = X509V3_EXT_nconf_nid(nullptr, nullptr, nid, value);
    if (ext == nullptr) return false;
    const int ok = X509_add_ext(raw, ext, -1);
    X509_EXTENSION_free(ext);
    return ok == 1;
  };
  if (!add_ext(NID_subject_alt_name, san) || !add_ext(NID_basic_constraints, "critical,CA:FALSE") ||
      !add_ext(NID_key_usage, "critical,digitalSignature") || !add_ext(NID_ext_key_usage, "serverAuth") ||
      X509_sign(raw, key.get(), EVP_sha256()) <= 0) {
    return out;
  }
  const std::unique_ptr<BIO, BioDel> cert_bio(BIO_new(BIO_s_mem()));
  const std::unique_ptr<BIO, BioDel> key_bio(BIO_new(BIO_s_mem()));
  if (!cert_bio || !key_bio || PEM_write_bio_X509(cert_bio.get(), raw) != 1 ||
      PEM_write_bio_PrivateKey(key_bio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    return out;
  }
  BUF_MEM* cert_mem = nullptr;
  BUF_MEM* key_mem = nullptr;
  BIO_get_mem_ptr(cert_bio.get(), &cert_mem);
  BIO_get_mem_ptr(key_bio.get(), &key_mem);
  if (cert_mem != nullptr && cert_mem->data != nullptr) out.cert.assign(cert_mem->data, cert_mem->length);
  if (key_mem != nullptr && key_mem->data != nullptr) out.key.assign(key_mem->data, key_mem->length);
  return out;
}

int CrossHostRedirectResetsSni() noexcept {
  // 跨主机 HTTPS 重定向不得继续套用旧主机的自定义 tls_server_name，必须改用新目标主机校验。
  const PemIdentity origin_id = MintSelfSigned("origin.test", "DNS:origin.test");
  const PemIdentity dest_id = MintSelfSigned("localhost", "DNS:localhost");
  if (origin_id.cert.empty() || dest_id.cert.empty()) return 40;
  auto origin_tls = nexora::TlsServerConfig::FromPem(origin_id.cert, origin_id.key);
  auto dest_tls = nexora::TlsServerConfig::FromPem(dest_id.cert, dest_id.key);
  auto client_tls = nexora::TlsClientConfig::CreateDefault();
  if (!origin_tls || !dest_tls || !client_tls) return 41;
  constexpr std::array alpn{nexora::AlpnProtocol::kHttp11};
  if (!origin_tls->SetAlpn(alpn) || !dest_tls->SetAlpn(alpn) || !client_tls->SetAlpn(alpn)) return 42;
  if (!client_tls->SetCaCertPem(origin_id.cert) || !client_tls->SetCaCertPem(dest_id.cert)) return 43;

  auto dest_listener = nexora::LoopbackListener::Bind();
  if (!dest_listener) return 44;
  const auto child = ::fork();
  if (child < 0) return 45;
  if (child == 0) {
    Destination dest_service;
    std::_Exit(example::Serve(*dest_listener, dest_service, &*dest_tls));
  }
  Redirect redirect{"https://localhost:" + std::to_string(dest_listener->Port()) + "/target", 307};
  const auto crossed = example::Loopback(
      redirect,
      [&](std::uint16_t port) noexcept {
        nexora::ClientConfig config;
        config.tls_config = &*client_tls;
        config.tls_server_name = "origin.test";
        nexora::HttpClient client(config);
        auto req = nexora::Request::Post("https://127.0.0.1:" + std::to_string(port) + "/start",
                                         nexora::Bytes::CopyFromString("retained body"));
        if (!req || !req->headers.Set("authorization", "secret")) return 46;
        auto resp = client.Execute(*req);
        return resp && resp->status.AsU16() == 200 ? 0 : 47;
      },
      &*origin_tls);
  int status = 0;
  if (::waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 48;
  return crossed;
}
}  // namespace

int main() {
  auto destination = nexora::LoopbackListener::Bind();
  if (!destination) return 1;
  const auto child = ::fork();
  if (child < 0) return 2;
  if (child == 0) {
    Destination service;
    std::_Exit(example::Serve(*destination, service, nullptr));
  }
  Redirect redirect{"http://127.0.0.1:" + std::to_string(destination->Port()) + "/target"};
  const auto crossed = example::Loopback(redirect, [](std::uint16_t port) noexcept {
    auto request = nexora::Request::Post("http://localhost:" + std::to_string(port) + "/start",
                                         nexora::Bytes::CopyFromString("retained body"));
    if (!request || !request->headers.Set("authorization", "secret") || !request->headers.Set("cookie", "secret") ||
        !request->headers.Set("proxy-authorization", "secret"))
      return 20;
    nexora::HttpClient client;
    auto response = client.Execute(*request);
    if (!response) std::fprintf(stderr, "cross-origin error: %d\n", response.error().code);
    return response && response->status.AsU16() == 200 ? 0 : 21;
  });
  int status = 0;
  if (::waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || crossed != 0) return 3;

  auto tls = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto client_tls = nexora::TlsClientConfig::CreateInsecureForTest();
  if (!tls || !client_tls) return 4;
  constexpr std::array alpn{nexora::AlpnProtocol::kHttp11};
  if (!tls->SetAlpn(alpn) || !client_tls->SetAlpn(alpn)) return 5;
  for (const std::uint16_t code : {std::uint16_t{307}, std::uint16_t{308}}) {
    Redirect downgrade{"http://127.0.0.1:1/plaintext", code};
    const auto rejected = example::Loopback(
        downgrade,
        [&](std::uint16_t port) noexcept {
          nexora::ClientConfig config;
          config.tls_config = &*client_tls;
          nexora::HttpClient client(config);
          auto request = nexora::Request::Post("https://localhost:" + std::to_string(port) + "/start",
                                               nexora::Bytes::CopyFromString("private body"));
          if (!request || !request->headers.Set("authorization", "secret")) return 22;
          auto response = client.Execute(*request);
          return !response && response.error() == nexora::Error::FromRuntime(nexora::RuntimeErrorCode::kInsecureRedirect) ? 0
                                                                                                                          : 23;
        },
        &*tls);
    if (rejected != 0) {
      std::fprintf(stderr, "downgrade %u result: %d\n", code, rejected);
      return rejected;
    }
  }
  if (const int rc = CrossHostRedirectResetsSni(); rc != 0) {
    std::fprintf(stderr, "cross-host sni result: %d\n", rc);
    return rc;
  }
}
