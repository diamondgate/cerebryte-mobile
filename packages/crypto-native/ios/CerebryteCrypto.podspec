require 'json'

package = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'CerebryteCrypto'
  s.version        = package['version']
  s.summary        = package['description']
  s.description    = package['description']
  s.license        = package['license']
  s.author         = 'Cerebryte contributors'
  s.homepage       = 'https://example.com'
  # CryptoKit's ML-DSA, X-Wing and HPKE suites need iOS 26.
  s.platforms      = { :ios => '26.0' }
  s.swift_version  = '6.0'
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_COMPILATION_MODE' => 'wholemodule'
  }

  # The Expo adapter and the CryptoKit code it calls. Nothing else under ios/ goes into the app.
  s.source_files = ['CerebryteCryptoModule.swift', 'Sources/CerebryteCryptoCore/**/*.swift']
end
