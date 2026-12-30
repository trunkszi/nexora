#pragma once

#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>

namespace nexora::detail::verify_detail {
inline constexpr std::size_t kMaxCerts = 64, kMaxDepth = 16, kMaxQueue = 256, kMaxProbes = 32;

inline int SignatureDigest(X509* cert) noexcept {
  const int signature = X509_get_signature_nid(cert);
  if (signature != NID_rsassaPss) {
    int digest = NID_undef, pkey_nid = NID_undef;
    if (!OBJ_find_sigid_algs(signature, &digest, &pkey_nid) || pkey_nid == NID_dsa) return -1;
    return digest;
  }
  // PSS encodes its digest in the parameters. An absent hashAlgorithm means SHA-1.
  const X509_ALGOR* algorithm = nullptr;
  X509_get0_signature(nullptr, &algorithm, cert);
  const void* value = nullptr;
  int type = 0;
  X509_ALGOR_get0(nullptr, &type, &value, algorithm);
  if (type != V_ASN1_SEQUENCE || !value) return -1;
  const auto* encoded = static_cast<const ASN1_STRING*>(value);
  const auto* data = ASN1_STRING_get0_data(encoded);
  const auto* end = data + ASN1_STRING_length(encoded);
  bssl::UniquePtr<RSA_PSS_PARAMS> params(d2i_RSA_PSS_PARAMS(nullptr, &data, ASN1_STRING_length(encoded)));
  if (!params || data != end) return -1;
  if (!params->hashAlgorithm) return NID_sha1;
  const ASN1_OBJECT* hash = nullptr;
  X509_ALGOR_get0(&hash, nullptr, nullptr, params->hashAlgorithm);
  return hash && OBJ_obj2nid(hash) != NID_undef ? OBJ_obj2nid(hash) : -1;
}

inline int SignaturePolicy(X509* cert) noexcept {
  const int digest = SignatureDigest(cert);
  if (digest < 0) return X509_V_ERR_CERT_REJECTED;
  if (digest == NID_md2 || digest == NID_md4 || digest == NID_md5 || digest == NID_sha1) return X509_V_ERR_CA_MD_TOO_WEAK;
  return X509_V_OK;
}

inline int VerifyChain(X509_STORE_CTX* ctx) noexcept {
  if (X509_verify_cert(ctx) != 1) {
    const int error = X509_STORE_CTX_get_error(ctx);
    return error == X509_V_OK ? X509_V_ERR_UNSPECIFIED : error;
  }
  auto* chain = X509_STORE_CTX_get0_chain(ctx);
  const auto count = sk_X509_num(chain);
  if (count == 0) return X509_V_ERR_UNSPECIFIED;
  for (std::size_t i = 0; i < count; ++i) {
    auto* cert = sk_X509_value(chain, i);
    auto* key = X509_get0_pubkey(cert);
    if (!key || EVP_PKEY_id(key) == EVP_PKEY_DSA) return X509_V_ERR_CERT_REJECTED;
    if (EVP_PKEY_id(key) == EVP_PKEY_RSA || EVP_PKEY_id(key) == EVP_PKEY_RSA_PSS) {
      const int bits = EVP_PKEY_bits(key);
      if (bits < 2048 || bits % 8 != 0) return i == 0 ? X509_V_ERR_EE_KEY_TOO_SMALL : X509_V_ERR_CA_KEY_TOO_SMALL;
    }
    // An anchor's self-signature authenticates no path edge. A directly trusted leaf still needs both checks.
    if (count > 1 && i + 1 == count) continue;
    if (const int error = SignaturePolicy(cert); error != X509_V_OK) return error;
  }
  return X509_V_OK;
}

inline int Probe(X509_STORE_CTX* outer, SSL* ssl, STACK_OF(X509) * issuers) noexcept {
  bssl::UniquePtr<X509_STORE_CTX> probe(X509_STORE_CTX_new());
  bssl::UniquePtr<X509_VERIFY_PARAM> params(X509_VERIFY_PARAM_new());
  auto* source = X509_STORE_CTX_get0_param(outer);
  if (!probe || !params ||
      !X509_STORE_CTX_init(probe.get(), X509_STORE_CTX_get0_store(outer), X509_STORE_CTX_get0_cert(outer), issuers) ||
      !X509_STORE_CTX_set_ex_data(probe.get(), SSL_get_ex_data_X509_STORE_CTX_idx(), ssl) ||
      !X509_VERIFY_PARAM_set1(params.get(), source))
    return X509_V_ERR_OUT_OF_MEM;
  // AWS-LC only copies host flags alongside DNS names, never for IP-only checks.
  X509_VERIFY_PARAM_set_hostflags(params.get(), X509_VERIFY_PARAM_get_hostflags(source));
  X509_STORE_CTX_set0_param(probe.get(), params.release());
  return VerifyChain(probe.get());
}

inline int VerifyPaths(X509_STORE_CTX* outer, SSL* ssl) noexcept {
  auto* peer = X509_STORE_CTX_get0_untrusted(outer);
  auto* leaf = X509_STORE_CTX_get0_cert(outer);
  if (!leaf || sk_X509_num(peer) > kMaxCerts) return X509_V_ERR_CERT_CHAIN_TOO_LONG;
  auto* params = X509_STORE_CTX_get0_param(outer);
  if (!X509_VERIFY_PARAM_set_flags(params, X509_V_FLAG_TRUSTED_FIRST)) return X509_V_ERR_OUT_OF_MEM;
  // Self-signed end entities lack keyCertSign. Permit direct trust only for
  // this exact leaf, never for a non-root issuer in the shared store.
  if (X509_NAME_cmp(X509_get_subject_name(leaf), X509_get_issuer_name(leaf)) == 0) {
    bssl::UniquePtr<STACK_OF(X509)> trusted(X509_STORE_CTX_get1_certs(outer, X509_get_subject_name(leaf)));
    for (std::size_t i = 0; i < sk_X509_num(trusted.get()); ++i) {
      if (X509_cmp(leaf, sk_X509_value(trusted.get(), i)) != 0) continue;
      auto* key = X509_get0_pubkey(leaf);
      if (!key || X509_verify(leaf, key) != 1) return X509_V_ERR_CERT_SIGNATURE_FAILURE;
      if (!X509_VERIFY_PARAM_set_flags(params, X509_V_FLAG_PARTIAL_CHAIN)) return X509_V_ERR_OUT_OF_MEM;
      break;
    }
  }
  const int depth = X509_VERIFY_PARAM_get_depth(params);
  if (depth < 0 || depth > static_cast<int>(kMaxDepth)) X509_VERIFY_PARAM_set_depth(params, static_cast<int>(kMaxDepth));
  if (!SSL_is_server(ssl)) {
    X509_VERIFY_PARAM_set_hostflags(params, X509_VERIFY_PARAM_get_hostflags(params) | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                                                X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
  }

  std::array<X509*, kMaxCerts> certs{leaf};
  std::size_t count = 1;
  for (std::size_t i = 0; i < sk_X509_num(peer); ++i) {
    auto* cert = sk_X509_value(peer, i);
    std::size_t j = 0;
    while (j < count && X509_cmp(certs[j], cert) != 0) ++j;
    if (j != count) continue;
    if (count == kMaxCerts) return X509_V_ERR_CERT_CHAIN_TOO_LONG;
    certs[count++] = cert;
  }

  const auto terminal = [](int error) noexcept {
    return error == X509_V_ERR_HOSTNAME_MISMATCH || error == X509_V_ERR_IP_ADDRESS_MISMATCH || error == X509_V_ERR_OUT_OF_MEM ||
           error == X509_V_ERR_EE_KEY_TOO_SMALL;
  };
  // AWS-LC can skip many expired issuers in one pass before bounded backtracking.
  int best = Probe(outer, ssl, peer);
  if (best == X509_V_OK) return VerifyChain(outer);
  if (count == 1 || terminal(best)) return best;

  struct Path {
    std::array<std::uint8_t, kMaxDepth + 1> ids{};
    std::uint8_t length{1};
  };
  std::array<Path, kMaxQueue> queue{};
  std::size_t tail = 1;
  // Reserve the first probe and a final verification on the outer context
  // so SSL_get0_verified_chain retains the selected chain.
  for (std::size_t head = 0; head < tail && head + 2 < kMaxProbes; ++head) {
    const auto& path = queue[head];
    const auto free_stack = [](STACK_OF(X509) * stack) { sk_X509_free(stack); };
    std::unique_ptr<STACK_OF(X509), decltype(free_stack)> issuers(sk_X509_new_null());
    if (!issuers) return X509_V_ERR_OUT_OF_MEM;
    for (std::size_t i = 1; i < path.length; ++i) {
      if (!sk_X509_push(issuers.get(), certs[path.ids[i]])) return X509_V_ERR_OUT_OF_MEM;
    }
    const int error = Probe(outer, ssl, issuers.get());
    if (error == X509_V_OK) {
      X509_STORE_CTX_set0_untrusted(outer, issuers.get());
      const int result = VerifyChain(outer);
      X509_STORE_CTX_set0_untrusted(outer, peer);
      return result;
    }
    if (terminal(error)) return error;
    if (best == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY || best == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT ||
        error == X509_V_ERR_CA_MD_TOO_WEAK || error == X509_V_ERR_CA_KEY_TOO_SMALL || error == X509_V_ERR_CERT_REJECTED)
      best = error;
    if (path.length > kMaxDepth) continue;
    auto* child = certs[path.ids[path.length - 1]];
    for (std::size_t i = 1; i < count && tail < kMaxQueue; ++i) {
      if (std::find(path.ids.begin(), path.ids.begin() + path.length, i) != path.ids.begin() + path.length ||
          X509_check_issued(certs[i], child) != X509_V_OK)
        continue;
      auto& next = queue[tail++];
      next = path;
      next.ids[next.length++] = static_cast<std::uint8_t>(i);
    }
  }
  return best;
}

inline int VerifyPeer(X509_STORE_CTX* ctx, void*) noexcept {
  auto* ssl = static_cast<SSL*>(X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));
  const int error = ssl ? VerifyPaths(ctx, ssl) : X509_V_ERR_UNSPECIFIED;
  X509_STORE_CTX_set_error(ctx, error);
  return error == X509_V_OK;
}
}  // namespace nexora::detail::verify_detail
