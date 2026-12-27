package expo.modules.cerebrytecrypto.crypto

/**
 * HPKE (RFC 9180) base mode in the suite of the engine's sealed boxes and sessions: X-Wing (KEM
 * 0x647a), HKDF-SHA256 and AES-256-GCM, all BoringSSL's.
 */
object Hpke {
  /**
   * RFC 9180 SetupBaseS to [recipientPublicKey] under [info]. Throws unless HPKE will encapsulate
   * to the key ([XWingKey.checkEncapsulationKey]).
   */
  fun setupSender(recipientPublicKey: ByteArray, info: ByteArray): HpkeSenderContext {
    if (!XWingKey.checkEncapsulationKey(recipientPublicKey)) {
      throw CryptoFailure.InvalidArgument("setupSender: not a key HPKE will encapsulate to")
    }
    val encapsulation = ByteArray(XWingKey.ENCAPSULATION_SIZE)
    val context = BoringSsl.hpkeSetupSender(recipientPublicKey, info, encapsulation)
    if (context == 0L) throw CryptoFailure.Refused("setupSender")
    return HpkeSenderContext(context, encapsulation)
  }

  /**
   * RFC 9180 SetupBaseR for [encapsulation] under [info]. Throws for an encapsulation that is not
   * 1120 bytes or that BoringSSL refuses, and once [key] is released.
   */
  fun setupRecipient(
    key: XWingKey,
    encapsulation: ByteArray,
    info: ByteArray
  ): HpkeRecipientContext {
    if (encapsulation.size != XWingKey.ENCAPSULATION_SIZE) {
      throw CryptoFailure.InvalidArgument("setupRecipient: the encapsulation is not 1120 bytes")
    }
    return key.use { pointer ->
      val context = BoringSsl.hpkeSetupRecipient(pointer, encapsulation, info)
      if (context == 0L) throw CryptoFailure.Refused("setupRecipient")
      HpkeRecipientContext(context)
    }
  }
}

/**
 * An HPKE sending context: its key and sequence number in BoringSSL's memory, behind a lock, so
 * calls from any thread take effect one at a time. Release frees the context, which BoringSSL
 * cleanses.
 */
class HpkeSenderContext internal constructor(pointer: Long, encapsulation: ByteArray) {
  private val context = NativeObject(pointer, "The HPKE context", BoringSsl::hpkeFree)
  private val encapsulationBytes = encapsulation

  /** The 1120-byte encapsulation, sent to the recipient. */
  val encapsulation: ByteArray
    get() = encapsulationBytes.copyOf()

  /**
   * Seals [plaintext] at the sequence number, then moves it on by one. BoringSSL moves it only
   * once it has sealed, so a refusal, such as the sequence being used up, leaves the context as it
   * was.
   */
  fun seal(plaintext: ByteArray, additionalData: ByteArray): ByteArray =
    context.use { pointer ->
      BoringSsl.hpkeSeal(pointer, additionalData, plaintext) ?: throw CryptoFailure.Refused("seal")
    }

  /** Frees the context, so every later seal throws. Idempotent. */
  fun release() = context.release()
}

/**
 * An HPKE receiving context: its key and sequence number in BoringSSL's memory, behind a lock, so
 * calls from any thread take effect one at a time. Release frees the context, which BoringSSL
 * cleanses.
 */
class HpkeRecipientContext internal constructor(pointer: Long) {
  private val context = NativeObject(pointer, "The HPKE context", BoringSsl::hpkeFree)

  /**
   * The plaintext of [ciphertext] sealed at the sequence number, having moved it on by one, or
   * null having left the context as it was: a wrong tag, a ciphertext shorter than the tag or one
   * sealed at another sequence number. BoringSSL moves the sequence only once a ciphertext opens.
   * Throws only once the context is released.
   */
  fun open(ciphertext: ByteArray, additionalData: ByteArray): ByteArray? =
    context.use { pointer -> BoringSsl.hpkeOpen(pointer, additionalData, ciphertext) }

  /** Frees the context, so every later open throws. Idempotent. */
  fun release() = context.release()
}
