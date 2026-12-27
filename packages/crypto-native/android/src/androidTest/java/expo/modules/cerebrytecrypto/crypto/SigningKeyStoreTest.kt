package expo.modules.cerebrytecrypto.crypto

import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.security.PrivateKey
import javax.crypto.SecretKey
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Storing signing keys: generate, reload, sign, delete, and each way a stored key can fail to
 * load, every one failing closed with nothing made in its place. Every key a test stores is
 * deleted after it.
 */
@RunWith(AndroidJUnit4::class)
class SigningKeyStoreTest {
  private val message = "a signed object".toByteArray(Charsets.US_ASCII)
  private val context = "cerebryte test context".toByteArray(Charsets.US_ASCII)
  private val keys = TestSigningKeys()
  private val store = keys.store

  @After fun deleteKeys() = keys.deleteAll()

  private fun verify(signature: ByteArray, key: SigningKey) =
    CompositeSignature.verify(key.publicKey, signature, message, context)

  private fun aliasesExist(id: String): List<Boolean> {
    val keyStore = TestSigningKeys.keyStore()
    return SigningKeyStore.aliases(id).map(keyStore::containsAlias)
  }

  /** The refusal of loading [id], which must be a [Expected]. */
  private inline fun <reified Expected : CryptoFailure> refusedLoad(id: String, name: String) {
    val failure = assertThrows(name) { store.load(id) }
    assertTrue("$name: ${failure::class.simpleName}", failure is Expected)
  }

  @Test
  fun storesReloadsSignsAndDeletes() {
    val key = keys.generate()
    val loaded = store.load(key.id)
    assertEquals(key.id, loaded.id)
    assertArrayEquals(key.publicKey, loaded.publicKey)
    assertEquals(key.protection, loaded.protection)
    assertTrue(verify(loaded.sign(message, context), key))
    assertEquals(listOf(true, true), aliasesExist(key.id))
    assertTrue(keys.recordFile(key.id).isFile)

    store.delete(key.id)
    assertEquals(listOf(false, false), aliasesExist(key.id))
    assertFalse(keys.recordFile(key.id).exists())
    val failure = assertThrows("deleted") { store.load(key.id) }
    assertEquals("loadSigningKey: no signing key is stored under that id", failure.message)
    // Idempotent, and a key already loaded cannot sign once its Keystore keys are gone.
    store.delete(key.id)
    val signing = assertThrows("loaded before the delete") { loaded.sign(message, context) }
    assertTrue("${signing::class.simpleName}", signing is CryptoFailure.Keystore)
  }

  @Test
  fun keepsTheStoredKeyOnceReleased() {
    val key = keys.generate()
    key.release()
    assertArrayEquals(key.publicKey, store.load(key.id).publicKey)
  }

  @Test
  fun makesAFreshKeyUnderAFreshIdEachTime() {
    val first = keys.generate()
    val second = keys.generate()
    assertNotEquals(first.id, second.id)
    assertFalse(first.publicKey.contentEquals(second.publicKey))
    for (id in listOf(first.id, second.id)) {
      assertEquals(32, id.length)
      assertTrue(id, id.all { it in "0123456789abcdef" })
    }
  }

  /**
   * The record in the no-backup files directory, of its fixed size and tag; the ECDSA key for
   * signing with SHA-256 alone; the seed's key for AES-256-GCM alone. Neither key asks for a user
   * authentication, so each signs once the device has been unlocked after it starts.
   */
  @Test
  fun storesTheRecordAndKeysWithTheDecidedAttributes() {
    val key = keys.generate()
    val record = keys.recordFile(key.id)
    assertEquals(keys.context.noBackupFilesDir, record.parentFile?.parentFile)
    val bytes = record.readBytes()
    assertEquals(SigningKeyRecord.SIZE, bytes.size)
    assertArrayEquals(SigningKeyRecord.TAG, bytes.copyOf(SigningKeyRecord.TAG.size))

    val keyStore = TestSigningKeys.keyStore()
    val (ecdsaAlias, seedWrapAlias) = SigningKeyStore.aliases(key.id)
    val ecdsaInfo = TestSigningKeys.keyInfo(ecdsaAlias)
    assertEquals(KeyProperties.KEY_ALGORITHM_EC, keyStore.getKey(ecdsaAlias, null).algorithm)
    assertEquals(256, ecdsaInfo.keySize)
    assertEquals(KeyProperties.PURPOSE_SIGN, ecdsaInfo.purposes)
    assertArrayEquals(arrayOf(KeyProperties.DIGEST_SHA256), ecdsaInfo.digests)
    assertFalse(ecdsaInfo.isUserAuthenticationRequired)

    val seedWrapInfo = TestSigningKeys.keyInfo(seedWrapAlias)
    assertEquals(KeyProperties.KEY_ALGORITHM_AES, keyStore.getKey(seedWrapAlias, null).algorithm)
    assertEquals(256, seedWrapInfo.keySize)
    assertEquals(
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
      seedWrapInfo.purposes
    )
    assertArrayEquals(arrayOf(KeyProperties.BLOCK_MODE_GCM), seedWrapInfo.blockModes)
    assertArrayEquals(
      arrayOf(KeyProperties.ENCRYPTION_PADDING_NONE),
      seedWrapInfo.encryptionPaddings
    )
    assertFalse(seedWrapInfo.isUserAuthenticationRequired)
  }

  /**
   * A record changed anywhere, cut short or made longer, is refused, and left as it is: the key is
   * not made again, and its Keystore keys stay. Put back, it loads.
   */
  @Test
  fun refusesATamperedRecordAndMakesNothingInItsPlace() {
    val key = keys.generate()
    val file = keys.recordFile(key.id)
    val stored = file.readBytes()
    val tag = SigningKeyRecord.TAG.size
    val publicKey = tag + CompositeSignature.PUBLIC_KEY_SIZE
    val nonce = publicKey + WrappedSeed.NONCE_SIZE
    val cases =
      listOf(
        "the tag" to flipped(stored, 0),
        "the tag's version" to flipped(stored, tag - 2),
        "the ML-DSA-65 public key" to flipped(stored, tag),
        "the ECDSA public key" to flipped(stored, publicKey - 1),
        "the nonce" to flipped(stored, publicKey),
        "the sealed seed" to flipped(stored, nonce),
        "the sealed seed's tag" to flipped(stored, stored.size - 1),
        "a dropped byte" to stored.copyOf(stored.size - 1),
        "a byte more" to stored + byteArrayOf(0),
        "nothing" to ByteArray(0),
        "garbage" to ByteArray(stored.size) { 0x5a },
      )
    for ((name, bytes) in cases) {
      file.writeBytes(bytes)
      refusedLoad<CryptoFailure.Unrecognized>(key.id, name)
      assertArrayEquals(name, bytes, file.readBytes())
      assertEquals(name, listOf(true, true), aliasesExist(key.id))
    }
    file.writeBytes(stored)
    assertArrayEquals(key.publicKey, store.load(key.id).publicKey)
  }

  /** The additional data binds the sealed seed to its key's id and the record's version. */
  @Test
  fun opensASealedSeedOnlyAsTheSeedOfItsOwnKey() {
    val key = keys.generate()
    val parts = SigningKeyRecord.parse(keys.recordFile(key.id).readBytes())!!
    val seedWrap =
      TestSigningKeys.keyStore().getKey(SigningKeyStore.aliases(key.id)[1], null) as SecretKey
    assertArrayEquals(
      SigningKeyRecord.TAG + key.id.toByteArray(Charsets.US_ASCII),
      WrappedSeed.additionalData(key.id)
    )
    val seed = parts.seed.open(seedWrap, key.id, "test")
    assertEquals(WrappedSeed.SEED_SIZE, seed.size)
    seed.fill(0)
    for (other in listOf(TestSigningKeys.freshId(), key.id.uppercase(), "")) {
      val failure = assertThrows(other) { parts.seed.open(seedWrap, other, "test") }
      assertTrue(other, failure is CryptoFailure.Unrecognized)
    }
  }

  /**
   * One key's record under another's id is refused: its seed opens under neither the other key's
   * Keystore key nor the other id. Under an id with no Keystore keys, the keys are missing.
   */
  @Test
  fun refusesARecordUnderAnotherKeysId() {
    val first = keys.generate()
    val second = keys.generate()
    val firstRecord = keys.recordFile(first.id).readBytes()
    keys.recordFile(second.id).writeBytes(firstRecord)
    refusedLoad<CryptoFailure.Unrecognized>(second.id, "the other key's record")

    val unknown = keys.track()
    keys.recordFile(unknown).writeBytes(firstRecord)
    refusedLoad<CryptoFailure.KeystoreKeyMissing>(unknown, "a record with no Keystore keys")
    assertEquals(listOf(false, false), aliasesExist(unknown))
    assertArrayEquals(first.publicKey, store.load(first.id).publicKey)
  }

  /** A stored key either of whose Keystore keys is gone fails closed, and nothing is made again. */
  @Test
  fun refusesAKeyWhoseKeystoreKeyIsMissing() {
    for (index in 0..1) {
      val key = keys.generate()
      val alias = SigningKeyStore.aliases(key.id)[index]
      val record = keys.recordFile(key.id).readBytes()
      TestSigningKeys.keyStore().deleteEntry(alias)
      val failure = assertThrows(alias) { store.load(key.id) }
      assertTrue(alias, failure is CryptoFailure.KeystoreKeyMissing)
      assertEquals(
        "loadSigningKey: the signing key's Android Keystore keys are missing",
        failure.message
      )
      assertFalse(alias, TestSigningKeys.keyStore().containsAlias(alias))
      assertArrayEquals(alias, record, keys.recordFile(key.id).readBytes())
      val signing = assertThrows(alias) { key.sign(message, context) }
      assertTrue(alias, signing is CryptoFailure.Keystore)
    }
  }

  /**
   * A generate that fails once both Keystore keys are made, here because the record cannot be
   * written, leaves no Keystore key and no record behind.
   */
  @Test
  fun leavesNothingBehindWhenAGenerateFailsHalfway() {
    val directory = keys.directory
    val aside = File(directory.parentFile, "${directory.name}.aside")
    assertTrue(!directory.exists() || directory.renameTo(aside))
    try {
      // A file where the directory should be, so no record can be written.
      assertTrue(directory.createNewFile())
      val before = TestSigningKeys.keyStore().aliases().toList().toSet()
      val failure = assertThrows("generate") { store.generate() }
      assertTrue("${failure::class.simpleName}", failure is CryptoFailure.Storage)
      assertEquals(before, TestSigningKeys.keyStore().aliases().toList().toSet())
      assertEquals(0L, directory.length())
    } finally {
      directory.delete()
      if (aside.exists()) assertTrue(aside.renameTo(directory))
    }
  }

  /**
   * The app's store makes a key only where the Keystore holds both of its keys in secure hardware.
   * Where it holds them in software, as an emulator's may, the store refuses to make one, leaving
   * nothing behind, and to load one.
   */
  @Test
  fun theAppsStoreTakesOnlySecureHardware() {
    val probe = keys.generate()
    val appStore = SigningKeyStore(keys.context)
    if (KeystoreLevel.SOFTWARE in listOf(probe.protection.ecdsa, probe.protection.seedWrap)) {
      val before = TestSigningKeys.keyStore().aliases().toList().toSet()
      val failure = assertThrows("generate") { appStore.generate() }
      assertTrue("${failure::class.simpleName}", failure is CryptoFailure.HardwareUnavailable)
      assertEquals(before, TestSigningKeys.keyStore().aliases().toList().toSet())
      val load = assertThrows("load") { appStore.load(probe.id) }
      assertTrue("${load::class.simpleName}", load is CryptoFailure.HardwareUnavailable)
    } else {
      val key = appStore.generate()
      keys.track(key.id)
      assertFalse(KeystoreLevel.SOFTWARE in listOf(key.protection.ecdsa, key.protection.seedWrap))
      assertEquals(mapOf("mldsa" to "software", "ecdsa" to "hardware"), key.protection.report)
    }
  }

  @Test
  fun theAppsPolicyTakesStrongBoxAndTheTrustedEnvironmentAlone() {
    val levels = listOf(KeystoreLevel.STRONGBOX, KeystoreLevel.TRUSTED_ENVIRONMENT)
    for (level in KeystoreLevel.entries) {
      assertEquals("$level", level in levels, KeystorePolicy.SECURE_HARDWARE.takes(level))
    }
  }

  /**
   * A key reads its protection from its Keystore keys, so one made outside the store reports no
   * stronger level than they are at; and one given a public key not its own signs nothing.
   */
  @Test
  fun aKeyReportsItsKeystoreKeysLevelWhoeverMakesIt() {
    val stored = keys.generate()
    val keyStore = TestSigningKeys.keyStore()
    val (ecdsaAlias, seedWrapAlias) = SigningKeyStore.aliases(stored.id)
    val ecdsa = keyStore.getKey(ecdsaAlias, null) as PrivateKey
    val seedWrap = keyStore.getKey(seedWrapAlias, null) as SecretKey
    val seed = SigningKeyRecord.parse(keys.recordFile(stored.id).readBytes())!!.seed
    val made = SigningKey(stored.id, stored.publicKey, ecdsa, seedWrap, seed)
    assertEquals(stored.protection, made.protection)
    assertEquals(keystoreLevel(ecdsa), made.protection.ecdsa)
    assertEquals(keystoreLevel(seedWrap), made.protection.seedWrap)
    assertTrue(verify(made.sign(message, context), stored))

    val otherPublicKey = keys.generate().publicKey
    val mismatched = SigningKey(stored.id, otherPublicKey, ecdsa, seedWrap, seed)
    val failure = assertThrows("another public key") { mismatched.sign(message, context) }
    assertTrue("${failure::class.simpleName}", failure is CryptoFailure.Refused)
  }

  @Test
  fun refusesAnIdThatIsNot32LowercaseHexDigits() {
    val id = "0a".repeat(16)
    for (bad in listOf("", id.uppercase(), id.dropLast(1), id + "0", "../" + id.drop(3))) {
      val load = assertThrows(bad) { store.load(bad) }
      assertEquals("loadSigningKey: the id is not 32 lowercase hex digits", load.message)
      val delete = assertThrows(bad) { store.delete(bad) }
      assertEquals("deleteSigningKey: the id is not 32 lowercase hex digits", delete.message)
    }
  }

  @Test
  fun deletesAnIdWithNoKeyAsDone() {
    val id = keys.track()
    store.delete(id)
    refusedLoad<CryptoFailure.NotFound>(id, "never stored")
  }

  /** What is already stored must stay readable: changing any of these orphans every stored key. */
  @Test
  fun keepsTheStoredFormatsNames() {
    assertEquals("CerebryteCrypto.signingKeys", SigningKeyStore.DIRECTORY)
    assertEquals(
      listOf("CerebryteCrypto.signingKey.$ID.ecdsa", "CerebryteCrypto.signingKey.$ID.seedWrap"),
      SigningKeyStore.aliases(ID)
    )
    assertArrayEquals(
      "cerebryte-android-signing-key-v1\n".toByteArray(Charsets.US_ASCII),
      SigningKeyRecord.TAG
    )
    assertEquals(33 + 2017 + 12 + 48, SigningKeyRecord.SIZE)
  }

  companion object {
    private const val ID = "000102030405060708090a0b0c0d0e0f"
  }
}
