package expo.modules.cerebrytecrypto.crypto

import android.content.Context
import android.os.UserManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.Key
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Signing keys stored under their ids, each as two Android Keystore keys and a record file:
 *
 * - an EC P-256 key for signing, which never leaves the Keystore;
 * - an AES-256-GCM key, which never leaves it either, wrapping the key's ML-DSA-65 seed;
 * - the record ([SigningKeyRecord]), with the wrapped seed and the public key, in the app's
 *   no-backup files directory, so it is never backed up nor restored to another device.
 *
 * Each Keystore key is asked of StrongBox, and of the trusted execution environment where the
 * device has no StrongBox. A key the Keystore holds anywhere else, in software or at a level it
 * does not report, is refused, and no software key is made in its place.
 *
 * The keys sign only once the device has been unlocked after it starts, as on iOS. The record is
 * in credential-encrypted storage, which Android decrypts only at the first unlock, and every call
 * here first checks the user is unlocked, so a key is never taken for missing before then. The
 * Keystore keys carry no unlock condition of their own. setUnlockedDeviceRequired would refuse
 * them whenever the device is locked, not only before its first unlock. A user authentication
 * condition needs a secure lock screen to make a key at all, and the Keystore invalidates the key
 * for good once the lock screen is removed.
 *
 * Calls on the store take effect one at a time, across every store in the process.
 */
class SigningKeyStore
internal constructor(
  context: Context,
  /**
   * Whether a key the Keystore holds in software is taken. Only the instrumentation tests set it,
   * and only on an emulator, whose Keystore may hold every key in software.
   */
  private val takesSoftware: Boolean
) {
  /** The app's store, which refuses any key the Keystore does not hold in secure hardware. */
  constructor(context: Context) : this(context, takesSoftware = false)

  private val appContext = context.applicationContext
  private val directory = File(appContext.noBackupFilesDir, DIRECTORY)
  private val keyStore: KeyStore by lazy { KeyStore.getInstance(PROVIDER).apply { load(null) } }

  /** Makes a key held where the platform keeps keys safest, under a fresh id, and stores it. */
  fun generate(): SigningKey =
    synchronized(LOCK) {
      checkUnlocked(GENERATE)
      val id =
        SecureRandomBytes.bytes(ID_SIZE.toDouble()).joinToString("") {
          (it.toInt() and 0xff).toString(16).padStart(2, '0')
        }
      val aliases = aliases(id)
      val inUse = keystore(GENERATE) { aliases.any(keyStore::containsAlias) }
      // 16 random bytes do not repeat, but a stored key is never replaced all the same.
      check(!inUse && !recordFile(id).exists()) { "$GENERATE: the fresh id is in use" }
      try {
        make(id)
      } catch (failure: Throwable) {
        // A key half made leaves nothing behind: no Keystore key and no record.
        try {
          remove(id)
        } catch (cleanup: Exception) {
          failure.addSuppressed(cleanup)
        }
        throw failure
      }
    }

  /**
   * The stored key under [id]. Throws if there is none, if what is stored there is not a key this
   * module wrote or was changed since, or if its Keystore keys are gone: a key that cannot be
   * loaded is never made again in its place.
   */
  fun load(id: String): SigningKey =
    synchronized(LOCK) {
      checkId(id, LOAD)
      checkUnlocked(LOAD)
      val record = read(id) ?: throw CryptoFailure.NotFound(LOAD)
      val parts = SigningKeyRecord.parse(record) ?: throw CryptoFailure.Unrecognized(LOAD)
      val (ecdsaAlias, seedWrapAlias) = aliases(id)
      keystore(LOAD) {
        val ecdsaKey = keyStore.getKey(ecdsaAlias, null) as? PrivateKey
        val seedWrapKey = keyStore.getKey(seedWrapAlias, null) as? SecretKey
        val certificate = keyStore.getCertificate(ecdsaAlias)
        if (ecdsaKey == null || seedWrapKey == null || certificate == null) {
          throw CryptoFailure.KeystoreKeyMissing(LOAD)
        }
        val protection =
          SigningKeyProtection(
            ecdsa = checkedLevel(ecdsaKey, LOAD),
            seedWrap = checkedLevel(seedWrapKey, LOAD)
          )
        val point = ecdsaPoint(certificate.publicKey) ?: throw CryptoFailure.Unrecognized(LOAD)
        val mldsaPublicKey = ByteArray(CompositeSignature.MLDSA_PUBLIC_KEY_SIZE)
        val seed = parts.seed.open(seedWrapKey, id, LOAD)
        val derived =
          try {
            BoringSsl.mldsaPublicKey(seed, mldsaPublicKey)
          } finally {
            seed.fill(0)
          }
        val publicKey = mldsaPublicKey + point
        if (!derived || !publicKey.contentEquals(parts.publicKey)) {
          throw CryptoFailure.Unrecognized(LOAD)
        }
        SigningKey(id, publicKey, protection, ecdsaKey, seedWrapKey, parts.seed)
      }
    }

  /**
   * Removes the stored key under [id]: both Keystore keys and the record. Idempotent: returns
   * where there is none. A key already loaded cannot sign once its Keystore keys are gone.
   */
  fun delete(id: String) =
    synchronized(LOCK) {
      checkId(id, DELETE)
      checkUnlocked(DELETE)
      try {
        remove(id)
      } catch (failure: IOException) {
        throw CryptoFailure.Storage(DELETE, failure)
      } catch (failure: Exception) {
        throw CryptoFailure.Keystore(DELETE, failure)
      }
    }

  private fun make(id: String): SigningKey {
    val (ecdsaAlias, seedWrapAlias) = aliases(id)
    val ecdsa = keystore(GENERATE) { inHardware { ecdsaKeyPair(ecdsaAlias, strongBox = it) } }
    val seedWrap = keystore(GENERATE) { inHardware { aesKey(seedWrapAlias, strongBox = it) } }
    val protection =
      keystore(GENERATE) {
        SigningKeyProtection(
          ecdsa = checkedLevel(ecdsa.private, GENERATE),
          seedWrap = checkedLevel(seedWrap, GENERATE)
        )
      }
    val point =
      ecdsaPoint(ecdsa.public)
        ?: throw CryptoFailure.Keystore(GENERATE, IllegalStateException("not a P-256 key"))
    val mldsaPublicKey = ByteArray(CompositeSignature.MLDSA_PUBLIC_KEY_SIZE)
    val seed = SecureRandomBytes.bytes(WrappedSeed.SEED_SIZE.toDouble())
    val wrapped =
      try {
        if (!BoringSsl.mldsaPublicKey(seed, mldsaPublicKey)) {
          throw CryptoFailure.Refused(GENERATE)
        }
        WrappedSeed.seal(seedWrap, id, seed, GENERATE)
      } finally {
        seed.fill(0)
      }
    val publicKey = mldsaPublicKey + point
    // Only a key whose public key `verify` takes is a key at all.
    if (!CompositeSignature.checkPublicKey(publicKey)) throw CryptoFailure.Refused(GENERATE)
    write(id, SigningKeyRecord.encode(publicKey, wrapped))
    return SigningKey(id, publicKey, protection, ecdsa.private, seedWrap, wrapped)
  }

  /** Deletes both Keystore keys of [id] and its record, trying each; throws the first failure. */
  private fun remove(id: String) {
    var failure: Exception? = null
    for (alias in aliases(id)) {
      try {
        keyStore.deleteEntry(alias)
      } catch (error: Exception) {
        failure = failure ?: error
      }
    }
    try {
      Files.deleteIfExists(recordFile(id).toPath())
    } catch (error: IOException) {
      failure = failure ?: error
    }
    if (failure != null) throw failure
  }

  /** The record under [id], or null where there is none. */
  private fun read(id: String): ByteArray? {
    val file = recordFile(id)
    try {
      if (!file.exists()) return null
      if (file.length() != SigningKeyRecord.SIZE.toLong()) throw CryptoFailure.Unrecognized(LOAD)
      return file.readBytes()
    } catch (failure: IOException) {
      throw CryptoFailure.Storage(LOAD, failure)
    }
  }

  /** Writes [record] under [id], never replacing a file already there. */
  private fun write(id: String, record: ByteArray) {
    try {
      if (!directory.isDirectory && !directory.mkdirs()) throw IOException("no directory")
      Files.write(
        recordFile(id).toPath(),
        record,
        StandardOpenOption.CREATE_NEW,
        StandardOpenOption.WRITE,
        StandardOpenOption.SYNC
      )
    } catch (failure: IOException) {
      throw CryptoFailure.Storage(GENERATE, failure)
    }
  }

  private fun recordFile(id: String) = File(directory, id)

  /** Where the Keystore holds [key], refused unless it is secure hardware this store takes. */
  private fun checkedLevel(key: Key, operation: String): KeystoreLevel {
    val level = levelOf(key)
    if (level == null || (level == KeystoreLevel.SOFTWARE && !takesSoftware)) {
      throw CryptoFailure.HardwareUnavailable(
        "$operation: the Android Keystore holds the key in neither StrongBox nor a trusted " +
          "execution environment, and no software key is made in its place"
      )
    }
    return level
  }

  private fun checkUnlocked(operation: String) {
    val users = appContext.getSystemService(UserManager::class.java)
    if (users?.isUserUnlocked != true) throw CryptoFailure.Locked(operation)
  }

  internal companion object {
    const val PROVIDER = "AndroidKeyStore"

    /** The record files' directory, under the no-backup files directory. */
    const val DIRECTORY = "CerebryteCrypto.signingKeys"
    const val ALIAS_PREFIX = "CerebryteCrypto.signingKey."
    const val ID_SIZE = 16
    private const val GENERATE = "generateSigningKey"
    private const val LOAD = "loadSigningKey"
    private const val DELETE = "deleteSigningKey"
    private val LOCK = Any()

    /** The DER SubjectPublicKeyInfo of a P-256 key before its uncompressed point. */
    private val P256_SPKI_PREFIX =
      "3059301306072a8648ce3d020106082a8648ce3d030107034200"
        .chunked(2)
        .map { it.toInt(16).toByte() }
        .toByteArray()

    /** The Keystore aliases of [id]'s ECDSA key and of its seed's wrapping key, in that order. */
    fun aliases(id: String) = listOf("$ALIAS_PREFIX$id.ecdsa", "$ALIAS_PREFIX$id.seedWrap")

    /** Refuses an id that is not 32 lowercase hex digits, the only form `generate` makes. */
    fun checkId(id: String, operation: String) {
      if (id.length != 2 * ID_SIZE || !id.all { it in '0'..'9' || it in 'a'..'f' }) {
        throw CryptoFailure.InvalidArgument("$operation: the id is not 32 lowercase hex digits")
      }
    }

    /** Where the Keystore holds [key], or null where it does not say. */
    fun levelOf(key: Key): KeystoreLevel? {
      val info =
        if (key is SecretKey) {
          SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
            as KeyInfo
        } else {
          KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
        }
      return when (info.securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeystoreLevel.STRONGBOX
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeystoreLevel.TRUSTED_ENVIRONMENT
        KeyProperties.SECURITY_LEVEL_SOFTWARE -> KeystoreLevel.SOFTWARE
        else -> null
      }
    }

    /** The uncompressed point of a P-256 public key, or null for any other key. */
    fun ecdsaPoint(key: PublicKey): ByteArray? {
      val encoded = key.encoded ?: return null
      val prefix = P256_SPKI_PREFIX.size
      if (
        encoded.size != prefix + CompositeSignature.ECDSA_PUBLIC_KEY_SIZE ||
          !encoded.copyOf(prefix).contentEquals(P256_SPKI_PREFIX)
      ) {
        return null
      }
      return encoded.copyOfRange(prefix, encoded.size)
    }

    /** [make] in StrongBox, or in the trusted execution environment where there is no StrongBox. */
    private inline fun <Made> inHardware(make: (strongBox: Boolean) -> Made): Made =
      try {
        make(true)
      } catch (unavailable: StrongBoxUnavailableException) {
        make(false)
      }

    private fun ecdsaKeyPair(alias: String, strongBox: Boolean): KeyPair {
      val spec =
        KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
          .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
          .setDigests(KeyProperties.DIGEST_SHA256)
          .setIsStrongBoxBacked(strongBox)
          .build()
      return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        .apply { initialize(spec) }
        .generateKeyPair()
    }

    private fun aesKey(alias: String, strongBox: Boolean): SecretKey {
      val spec =
        KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
          )
          .setKeySize(256)
          .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
          .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
          .setRandomizedEncryptionRequired(true)
          .setIsStrongBoxBacked(strongBox)
          .build()
      return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        .apply { init(spec) }
        .generateKey()
    }
  }
}
