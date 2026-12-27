import SwiftUI

/// An empty app for the module's tests to run in on a simulator. The SwiftPM test host there has no
/// Keychain entitlement; an app signed to run locally has one, so the Keychain tests run here.
@main
struct KeychainHostApp: App {
  var body: some Scene {
    WindowGroup { Text("Keychain test host") }
  }
}
