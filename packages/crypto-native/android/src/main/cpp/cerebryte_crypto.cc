// The JNI shim between the crypto package's BoringSsl object and BoringSSL. It copies bytes in
// and out of Java arrays and calls BoringSSL, and holds no cryptography of its own. The Kotlin
// side checks every length the contract sets; the shim checks them again, so a wrong length
// fails rather than reading or writing out of bounds. It refuses with null, false or 0, and the
// Kotlin side names the call that was refused. The secrets the shim holds live only in memory
// BoringSSL allocates, which the shim or BoringSSL cleanses before it is freed, or in the shim's
// own stack frames, which the shim cleanses before it returns. What BoringSSL keeps in its own
// frames during a call is BoringSSL's to cleanse.
#include <jni.h>

#include <openssl/aead.h>
#include <openssl/bytestring.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/hpke.h>
#include <openssl/mem.h>
#include <openssl/mldsa.h>
#include <openssl/sha.h>
#include <openssl/xwing.h>

#include <cstdint>
#include <cstring>

namespace {

constexpr size_t kMldsaPublicKeyBytes = MLDSA65_PUBLIC_KEY_BYTES;
constexpr size_t kEcdsaPublicKeyBytes = 65;
constexpr size_t kCompositePublicKeyBytes = kMldsaPublicKeyBytes + kEcdsaPublicKeyBytes;
// len(ctx) is a single byte in RFC 10073, and ML-DSA takes a context of at most 255 bytes.
constexpr size_t kMaxContextBytes = 255;
constexpr size_t kTagBytes = 16;
constexpr size_t kAesKeyBytes = 32;
constexpr size_t kNonceBytes = 12;
// The longest plaintext a seal takes: its ciphertext and tag must fit a Java array.
constexpr size_t kMaxSealInputBytes = INT32_MAX - kTagBytes;

// A copy of a Java byte array, in memory BoringSSL allocates, cleansed before it is freed: an
// ML-DSA-65 seed is one such copy. The shim works on the copy, so the bytes it checks are the
// bytes it uses.
class Bytes {
 public:
  Bytes(JNIEnv *env, jbyteArray array)
      : size_(static_cast<size_t>(env->GetArrayLength(array))),
        data_(static_cast<uint8_t *>(OPENSSL_malloc(size_ == 0 ? 1 : size_))) {
    if (data_ != nullptr && size_ > 0) {
      env->GetByteArrayRegion(array, 0, static_cast<jsize>(size_),
                              reinterpret_cast<jbyte *>(data_));
    }
  }
  ~Bytes() {
    if (data_ != nullptr) {
      OPENSSL_cleanse(data_, size_);
    }
    OPENSSL_free(data_);
  }
  Bytes(const Bytes &) = delete;
  Bytes &operator=(const Bytes &) = delete;

  bool ok() const { return data_ != nullptr; }
  const uint8_t *data() const { return data_; }
  size_t size() const { return size_; }

 private:
  size_t size_;
  uint8_t *data_;
};

// Clears BoringSSL's error queue for this thread when a call returns: the shim reports failure by
// its return value, and the queue would otherwise keep each failure's entries.
class ClearErrors {
 public:
  ClearErrors() = default;
  ~ClearErrors() { ERR_clear_error(); }
  ClearErrors(const ClearErrors &) = delete;
  ClearErrors &operator=(const ClearErrors &) = delete;
};

// Writes `size` bytes into the Java array `out`, which must be exactly that long.
bool WriteExact(JNIEnv *env, jbyteArray out, const uint8_t *bytes, size_t size) {
  if (static_cast<size_t>(env->GetArrayLength(out)) != size) {
    return false;
  }
  env->SetByteArrayRegion(out, 0, static_cast<jsize>(size),
                          reinterpret_cast<const jbyte *>(bytes));
  return true;
}

// A new Java array holding `size` bytes, or null if the JVM cannot make one.
jbyteArray NewArray(JNIEnv *env, const uint8_t *bytes, size_t size) {
  jbyteArray array = env->NewByteArray(static_cast<jsize>(size));
  if (array != nullptr && size > 0) {
    env->SetByteArrayRegion(array, 0, static_cast<jsize>(size),
                            reinterpret_cast<const jbyte *>(bytes));
  }
  return array;
}

// The answer of a call that has already moved an HPKE context on: `result`, made before the call
// to hold `expected` bytes so that delivering the answer cannot fail, filled with what BoringSSL
// gave. Should BoringSSL give another length, the answer is a new array of that length, which the
// JavaScript adapter refuses as a native fault, releasing the context.
jbyteArray Committed(JNIEnv *env, jbyteArray result, size_t expected, const uint8_t *bytes,
                     size_t size) {
  if (size != expected) {
    return NewArray(env, bytes, size);
  }
  if (size > 0) {
    env->SetByteArrayRegion(result, 0, static_cast<jsize>(size),
                            reinterpret_cast<const jbyte *>(bytes));
  }
  return result;
}

// The two halves of a composite public key, parsed from its canonical 2017-byte encoding.
struct CompositeKey {
  MLDSA65_public_key mldsa;
  bssl::UniquePtr<EC_KEY> ecdsa;
};

// Parses mldsaPK || tradPK (RFC 10073 section 4.1). BoringSSL's parsers already take only the
// canonical encoding of each half: MLDSA65_parse_public_key takes exactly 1952 bytes, any of
// which encode a key, and EC_POINT_oct2point refuses a P-256 point off the curve, or with a
// coordinate not below the field prime. The checks that each half re-encodes to exactly the bytes
// given are defence in depth behind those parsers: no input the tests hold reaches them, so the
// tests do not pin them.
bool ParseCompositeKey(const Bytes &bytes, CompositeKey *out) {
  if (bytes.size() != kCompositePublicKeyBytes) {
    return false;
  }
  CBS mldsa;
  CBS_init(&mldsa, bytes.data(), kMldsaPublicKeyBytes);
  if (!MLDSA65_parse_public_key(&out->mldsa, &mldsa)) {
    return false;
  }
  bssl::ScopedCBB reencoded;
  if (!CBB_init(reencoded.get(), kMldsaPublicKeyBytes) ||
      !MLDSA65_marshal_public_key(reencoded.get(), &out->mldsa) ||
      CBB_len(reencoded.get()) != kMldsaPublicKeyBytes ||
      std::memcmp(CBB_data(reencoded.get()), bytes.data(), kMldsaPublicKeyBytes) != 0) {
    return false;
  }

  const EC_GROUP *group = EC_group_p256();
  const uint8_t *point_bytes = bytes.data() + kMldsaPublicKeyBytes;
  bssl::UniquePtr<EC_POINT> point(EC_POINT_new(group));
  uint8_t point_reencoded[kEcdsaPublicKeyBytes];
  if (point == nullptr ||
      !EC_POINT_oct2point(group, point.get(), point_bytes, kEcdsaPublicKeyBytes, nullptr) ||
      EC_POINT_point2oct(group, point.get(), POINT_CONVERSION_UNCOMPRESSED, point_reencoded,
                         sizeof(point_reencoded), nullptr) != kEcdsaPublicKeyBytes ||
      std::memcmp(point_reencoded, point_bytes, kEcdsaPublicKeyBytes) != 0) {
    return false;
  }
  out->ecdsa.reset(EC_KEY_new());
  return out->ecdsa != nullptr && EC_KEY_set_group(out->ecdsa.get(), group) &&
         EC_KEY_set_public_key(out->ecdsa.get(), point.get());
}

// The ML-DSA-65 private key a 32-byte seed expands to, in memory BoringSSL allocates, cleansed
// before it is freed. get() is null where the seed is not 32 bytes or BoringSSL fails.
class MldsaPrivateKey {
 public:
  explicit MldsaPrivateKey(const Bytes &seed)
      : key_(static_cast<MLDSA65_private_key *>(OPENSSL_malloc(sizeof(MLDSA65_private_key)))) {
    if (key_ != nullptr &&
        (seed.size() != MLDSA_SEED_BYTES ||
         !MLDSA65_private_key_from_seed(key_, seed.data(), seed.size()))) {
      Clear();
    }
  }
  ~MldsaPrivateKey() { Clear(); }
  MldsaPrivateKey(const MldsaPrivateKey &) = delete;
  MldsaPrivateKey &operator=(const MldsaPrivateKey &) = delete;

  const MLDSA65_private_key *get() const { return key_; }

 private:
  void Clear() {
    if (key_ != nullptr) {
      OPENSSL_cleanse(key_, sizeof(MLDSA65_private_key));
      OPENSSL_free(key_);
      key_ = nullptr;
    }
  }

  MLDSA65_private_key *key_;
};

const EVP_HPKE_KEM *Kem() { return EVP_hpke_xwing(); }
const EVP_HPKE_KDF *Kdf() { return EVP_hpke_hkdf_sha256(); }
const EVP_HPKE_AEAD *Aead() { return EVP_hpke_aes_256_gcm(); }

}  // namespace

#define CEREBRYTE_JNI(returns, name) \
  extern "C" JNIEXPORT returns JNICALL Java_expo_modules_cerebrytecrypto_crypto_BoringSsl_##name

// Whether `public_key` is a canonical composite public key.
CEREBRYTE_JNI(jboolean, compositeCheckPublicKey)(JNIEnv *env, jobject, jbyteArray public_key) {
  ClearErrors clear;
  Bytes key(env, public_key);
  CompositeKey parsed;
  return key.ok() && ParseCompositeKey(key, &parsed);
}

// RFC 10073 section 3.3 for MLDSA65-ECDSA-P256-SHA512 over the message representative M' the
// Kotlin side frames: true only if both halves verify. ML-DSA-65 verifies M' under
// `mldsa_context`, the scheme's label. The ECDSA half must be DER, and verifies over SHA-256 of M';
// BoringSSL refuses r or s outside 1 to n - 1 and accepts a high S. ECDSA_SIG_from_bytes already
// takes only strict DER with nothing after it; the check that it re-encodes to exactly the bytes
// received is defence in depth behind that parser, which the tests do not pin.
CEREBRYTE_JNI(jboolean, compositeVerify)
(JNIEnv *env, jobject, jbyteArray public_key, jbyteArray signature, jbyteArray representative,
 jbyteArray mldsa_context) {
  ClearErrors clear;
  Bytes key(env, public_key);
  Bytes sig(env, signature);
  Bytes rep(env, representative);
  Bytes context(env, mldsa_context);
  CompositeKey parsed;
  if (!key.ok() || !sig.ok() || !rep.ok() || !context.ok() || !ParseCompositeKey(key, &parsed) ||
      sig.size() <= MLDSA65_SIGNATURE_BYTES) {
    return false;
  }
  const uint8_t *der = sig.data() + MLDSA65_SIGNATURE_BYTES;
  const size_t der_size = sig.size() - MLDSA65_SIGNATURE_BYTES;
  bssl::UniquePtr<ECDSA_SIG> ecdsa(ECDSA_SIG_from_bytes(der, der_size));
  uint8_t *reencoded = nullptr;
  size_t reencoded_size = 0;
  if (ecdsa == nullptr || !ECDSA_SIG_to_bytes(&reencoded, &reencoded_size, ecdsa.get())) {
    return false;
  }
  const bool canonical =
      reencoded_size == der_size && std::memcmp(reencoded, der, der_size) == 0;
  OPENSSL_free(reencoded);
  if (!canonical) {
    return false;
  }
  uint8_t digest[SHA256_DIGEST_LENGTH];
  SHA256(rep.data(), rep.size(), digest);
  return MLDSA65_verify(&parsed.mldsa, sig.data(), MLDSA65_SIGNATURE_BYTES, rep.data(),
                        rep.size(), context.data(), context.size()) == 1 &&
         ECDSA_do_verify(digest, sizeof(digest), ecdsa.get(), parsed.ecdsa.get()) == 1;
}

// The 1952-byte ML-DSA-65 public key of the 32-byte `seed`, written to `public_key`, which must be
// exactly that long; false otherwise.
CEREBRYTE_JNI(jboolean, mldsaPublicKey)
(JNIEnv *env, jobject, jbyteArray seed, jbyteArray public_key) {
  ClearErrors clear;
  Bytes seed_bytes(env, seed);
  if (!seed_bytes.ok()) {
    return false;
  }
  MldsaPrivateKey key(seed_bytes);
  MLDSA65_public_key derived;
  bssl::ScopedCBB encoded;
  return key.get() != nullptr && MLDSA65_public_from_private(&derived, key.get()) &&
         CBB_init(encoded.get(), kMldsaPublicKeyBytes) &&
         MLDSA65_marshal_public_key(encoded.get(), &derived) &&
         CBB_len(encoded.get()) == kMldsaPublicKeyBytes &&
         WriteExact(env, public_key, CBB_data(encoded.get()), kMldsaPublicKeyBytes);
}

// ML-DSA-65's hedged signature of the message representative M' under `mldsa_context`, the
// scheme's label, with the key of the 32-byte `seed`: 3309 bytes, or null. The context is at most
// 255 bytes, as ML-DSA requires.
CEREBRYTE_JNI(jbyteArray, mldsaSign)
(JNIEnv *env, jobject, jbyteArray seed, jbyteArray representative, jbyteArray mldsa_context) {
  ClearErrors clear;
  Bytes seed_bytes(env, seed);
  Bytes rep(env, representative);
  Bytes context(env, mldsa_context);
  if (!seed_bytes.ok() || !rep.ok() || !context.ok() || context.size() > kMaxContextBytes) {
    return nullptr;
  }
  MldsaPrivateKey key(seed_bytes);
  uint8_t signature[MLDSA65_SIGNATURE_BYTES];
  if (key.get() == nullptr || !MLDSA65_sign(signature, key.get(), rep.data(), rep.size(),
                                            context.data(), context.size())) {
    return nullptr;
  }
  return NewArray(env, signature, sizeof(signature));
}

// A fresh X-Wing key from BoringSSL's secure random source, its public key written to
// `public_key`; 0 on failure. Free it with xwingFree.
CEREBRYTE_JNI(jlong, xwingGenerate)(JNIEnv *env, jobject, jbyteArray public_key) {
  ClearErrors clear;
  bssl::UniquePtr<EVP_HPKE_KEY> key(EVP_HPKE_KEY_new());
  uint8_t bytes[XWING_PUBLIC_KEY_BYTES];
  size_t size = 0;
  if (key == nullptr || !EVP_HPKE_KEY_generate(key.get(), Kem()) ||
      !EVP_HPKE_KEY_public_key(key.get(), bytes, &size, sizeof(bytes)) ||
      size != XWING_PUBLIC_KEY_BYTES || !WriteExact(env, public_key, bytes, size)) {
    return 0;
  }
  return reinterpret_cast<jlong>(key.release());
}

// The X-Wing key whose private key is the 32-byte `seed`, its public key written to
// `public_key`; 0 on failure. For the engine's vectors only.
CEREBRYTE_JNI(jlong, xwingFromSeed)(JNIEnv *env, jobject, jbyteArray seed, jbyteArray public_key) {
  ClearErrors clear;
  Bytes seed_bytes(env, seed);
  bssl::UniquePtr<EVP_HPKE_KEY> key(EVP_HPKE_KEY_new());
  uint8_t bytes[XWING_PUBLIC_KEY_BYTES];
  size_t size = 0;
  if (!seed_bytes.ok() || seed_bytes.size() != XWING_PRIVATE_KEY_BYTES || key == nullptr ||
      !EVP_HPKE_KEY_init(key.get(), Kem(), seed_bytes.data(), seed_bytes.size()) ||
      !EVP_HPKE_KEY_public_key(key.get(), bytes, &size, sizeof(bytes)) ||
      size != XWING_PUBLIC_KEY_BYTES || !WriteExact(env, public_key, bytes, size)) {
    return 0;
  }
  return reinterpret_cast<jlong>(key.release());
}

// X-Wing's own Decapsulate with the key `key`: the 32-byte shared secret, or null. For the
// engine's vectors only.
CEREBRYTE_JNI(jbyteArray, xwingDecapsulate)
(JNIEnv *env, jobject, jlong key, jbyteArray encapsulation) {
  ClearErrors clear;
  Bytes ciphertext(env, encapsulation);
  if (!ciphertext.ok() || ciphertext.size() != XWING_CIPHERTEXT_BYTES) {
    return nullptr;
  }
  uint8_t seed[XWING_PRIVATE_KEY_BYTES];
  size_t seed_size = 0;
  if (!EVP_HPKE_KEY_private_key(reinterpret_cast<const EVP_HPKE_KEY *>(key), seed, &seed_size,
                                sizeof(seed)) ||
      seed_size != sizeof(seed)) {
    OPENSSL_cleanse(seed, sizeof(seed));
    return nullptr;
  }
  auto *private_key =
      static_cast<XWING_private_key *>(OPENSSL_malloc(sizeof(XWING_private_key)));
  uint8_t secret[XWING_SHARED_SECRET_BYTES];
  CBS cbs;
  CBS_init(&cbs, seed, sizeof(seed));
  const bool decapsulated = private_key != nullptr &&
                            XWING_parse_private_key(private_key, &cbs) &&
                            XWING_decap(secret, ciphertext.data(), private_key);
  OPENSSL_free(private_key);
  OPENSSL_cleanse(seed, sizeof(seed));
  jbyteArray result = decapsulated ? NewArray(env, secret, sizeof(secret)) : nullptr;
  OPENSSL_cleanse(secret, sizeof(secret));
  return result;
}

// Frees the X-Wing key, which BoringSSL cleanses.
CEREBRYTE_JNI(void, xwingFree)(JNIEnv *, jobject, jlong key) {
  EVP_HPKE_KEY_free(reinterpret_cast<EVP_HPKE_KEY *>(key));
}

// RFC 9180 SetupBaseS to the X-Wing key `public_key` under `info`, the encapsulation written to
// `encapsulation`; 0 if HPKE will not encapsulate to the key or BoringSSL fails. BoringSSL refuses
// an ML-KEM-768 coefficient of q or more, and an X25519 key whose shared secret is all zero.
CEREBRYTE_JNI(jlong, hpkeSetupSender)
(JNIEnv *env, jobject, jbyteArray public_key, jbyteArray info, jbyteArray encapsulation) {
  ClearErrors clear;
  Bytes key(env, public_key);
  Bytes info_bytes(env, info);
  bssl::UniquePtr<EVP_HPKE_CTX> context(EVP_HPKE_CTX_new());
  uint8_t enc[XWING_CIPHERTEXT_BYTES];
  size_t enc_size = 0;
  if (!key.ok() || !info_bytes.ok() || key.size() != XWING_PUBLIC_KEY_BYTES ||
      context == nullptr ||
      !EVP_HPKE_CTX_setup_sender(context.get(), enc, &enc_size, sizeof(enc), Kem(), Kdf(),
                                 Aead(), key.data(), key.size(), info_bytes.data(),
                                 info_bytes.size()) ||
      enc_size != XWING_CIPHERTEXT_BYTES || !WriteExact(env, encapsulation, enc, enc_size)) {
    return 0;
  }
  return reinterpret_cast<jlong>(context.release());
}

// RFC 9180 SetupBaseR for `encapsulation` under `info` with the X-Wing key `key`; 0 if BoringSSL
// refuses, as it does an encapsulation whose X25519 part gives an all-zero shared secret.
CEREBRYTE_JNI(jlong, hpkeSetupRecipient)
(JNIEnv *env, jobject, jlong key, jbyteArray encapsulation, jbyteArray info) {
  ClearErrors clear;
  Bytes enc(env, encapsulation);
  Bytes info_bytes(env, info);
  bssl::UniquePtr<EVP_HPKE_CTX> context(EVP_HPKE_CTX_new());
  if (!enc.ok() || !info_bytes.ok() || enc.size() != XWING_CIPHERTEXT_BYTES ||
      context == nullptr ||
      !EVP_HPKE_CTX_setup_recipient(context.get(), reinterpret_cast<const EVP_HPKE_KEY *>(key),
                                    Kdf(), Aead(), enc.data(), enc.size(), info_bytes.data(),
                                    info_bytes.size())) {
    return 0;
  }
  return reinterpret_cast<jlong>(context.release());
}

// Seals `plaintext` at the context's sequence number: the ciphertext and tag, or null, sealing
// nothing. BoringSSL moves the sequence on only once it has sealed, and refuses once it is used up.
CEREBRYTE_JNI(jbyteArray, hpkeSeal)
(JNIEnv *env, jobject, jlong context, jbyteArray additional_data, jbyteArray plaintext) {
  ClearErrors clear;
  Bytes ad(env, additional_data);
  Bytes in(env, plaintext);
  if (!ad.ok() || !in.ok() || in.size() > kMaxSealInputBytes) {
    return nullptr;
  }
  const size_t expected = in.size() + kTagBytes;
  jbyteArray result = env->NewByteArray(static_cast<jsize>(expected));
  auto *out = static_cast<uint8_t *>(OPENSSL_malloc(expected));
  size_t out_size = 0;
  jbyteArray answer = nullptr;
  if (result != nullptr && out != nullptr &&
      EVP_HPKE_CTX_seal(reinterpret_cast<EVP_HPKE_CTX *>(context), out, &out_size, expected,
                        in.data(), in.size(), ad.data(), ad.size())) {
    answer = Committed(env, result, expected, out, out_size);
  }
  OPENSSL_free(out);
  return answer;
}

// Opens `ciphertext` sealed at the context's sequence number: the plaintext, or null for anything
// that does not open. BoringSSL moves the sequence on only once a ciphertext opens, so a null
// leaves the context as it was.
CEREBRYTE_JNI(jbyteArray, hpkeOpen)
(JNIEnv *env, jobject, jlong context, jbyteArray additional_data, jbyteArray ciphertext) {
  ClearErrors clear;
  Bytes ad(env, additional_data);
  Bytes in(env, ciphertext);
  if (!ad.ok() || !in.ok() || in.size() < kTagBytes) {
    return nullptr;
  }
  const size_t expected = in.size() - kTagBytes;
  jbyteArray result = env->NewByteArray(static_cast<jsize>(expected));
  auto *out = static_cast<uint8_t *>(OPENSSL_malloc(expected == 0 ? 1 : expected));
  size_t out_size = 0;
  jbyteArray answer = nullptr;
  if (result != nullptr && out != nullptr &&
      EVP_HPKE_CTX_open(reinterpret_cast<EVP_HPKE_CTX *>(context), out, &out_size, expected,
                        in.data(), in.size(), ad.data(), ad.size())) {
    answer = Committed(env, result, expected, out, out_size);
  }
  OPENSSL_free(out);
  return answer;
}

// Frees the HPKE context, which BoringSSL cleanses.
CEREBRYTE_JNI(void, hpkeFree)(JNIEnv *, jobject, jlong context) {
  EVP_HPKE_CTX_free(reinterpret_cast<EVP_HPKE_CTX *>(context));
}

// AES-256-GCM with a 32-byte key, a 12-byte nonce and a 16-byte tag: the ciphertext and tag, or
// null.
CEREBRYTE_JNI(jbyteArray, aesGcmSeal)
(JNIEnv *env, jobject, jbyteArray key, jbyteArray nonce, jbyteArray plaintext,
 jbyteArray additional_data) {
  ClearErrors clear;
  Bytes key_bytes(env, key);
  Bytes nonce_bytes(env, nonce);
  Bytes in(env, plaintext);
  Bytes ad(env, additional_data);
  if (!key_bytes.ok() || !nonce_bytes.ok() || !in.ok() || !ad.ok() ||
      key_bytes.size() != kAesKeyBytes || nonce_bytes.size() != kNonceBytes ||
      in.size() > kMaxSealInputBytes) {
    return nullptr;
  }
  bssl::UniquePtr<EVP_AEAD_CTX> aead(EVP_AEAD_CTX_new(EVP_aead_aes_256_gcm(), key_bytes.data(),
                                                      key_bytes.size(), kTagBytes));
  const size_t expected = in.size() + kTagBytes;
  auto *out = static_cast<uint8_t *>(OPENSSL_malloc(expected));
  size_t out_size = 0;
  jbyteArray result = nullptr;
  if (aead != nullptr && out != nullptr &&
      EVP_AEAD_CTX_seal(aead.get(), out, &out_size, expected, nonce_bytes.data(),
                        nonce_bytes.size(), in.data(), in.size(), ad.data(), ad.size())) {
    result = NewArray(env, out, out_size);
  }
  OPENSSL_free(out);
  return result;
}

// Reverses aesGcmSeal: the plaintext, or null unless the tag authenticates.
CEREBRYTE_JNI(jbyteArray, aesGcmOpen)
(JNIEnv *env, jobject, jbyteArray key, jbyteArray nonce, jbyteArray ciphertext,
 jbyteArray additional_data) {
  ClearErrors clear;
  Bytes key_bytes(env, key);
  Bytes nonce_bytes(env, nonce);
  Bytes in(env, ciphertext);
  Bytes ad(env, additional_data);
  if (!key_bytes.ok() || !nonce_bytes.ok() || !in.ok() || !ad.ok() ||
      key_bytes.size() != kAesKeyBytes || nonce_bytes.size() != kNonceBytes ||
      in.size() < kTagBytes) {
    return nullptr;
  }
  bssl::UniquePtr<EVP_AEAD_CTX> aead(EVP_AEAD_CTX_new(EVP_aead_aes_256_gcm(), key_bytes.data(),
                                                      key_bytes.size(), kTagBytes));
  const size_t expected = in.size() - kTagBytes;
  auto *out = static_cast<uint8_t *>(OPENSSL_malloc(expected == 0 ? 1 : expected));
  size_t out_size = 0;
  jbyteArray result = nullptr;
  if (aead != nullptr && out != nullptr &&
      EVP_AEAD_CTX_open(aead.get(), out, &out_size, expected, nonce_bytes.data(),
                        nonce_bytes.size(), in.data(), in.size(), ad.data(), ad.size())) {
    result = NewArray(env, out, out_size);
  }
  OPENSSL_free(out);
  return result;
}
