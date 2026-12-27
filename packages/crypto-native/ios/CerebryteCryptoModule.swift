import ExpoModulesCore

/// The Expo adapter: it maps JavaScript calls onto CerebryteCryptoCore and holds no logic.
/// A Uint8Array comes in as Data, and Data goes back as a new Uint8Array.
public class CerebryteCryptoModule: Module {
  public func definition() -> ModuleDefinition {
    Name("CerebryteCrypto")

    AsyncFunction("sha256") { (data: Data) -> Data in
      Hashes.sha256(data)
    }

    AsyncFunction("sha512") { (data: Data) -> Data in
      Hashes.sha512(data)
    }

    AsyncFunction("randomBytes") { (length: Double) throws -> Data in
      try SecureRandom.bytes(length: length)
    }

    // Synchronous, as the session client reads its clock.
    Function("elapsedMilliseconds") { () -> Double in
      ElapsedClock.milliseconds()
    }
  }
}
