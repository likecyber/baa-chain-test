import Foundation
import DeviceCheck
import Security

print("=== DeviceCheck ===")
print("DCDevice.current.isSupported =", DCDevice.current.isSupported)

let sem = DispatchSemaphore(value: 0)

if DCDevice.current.isSupported {
    DCDevice.current.generateToken { data, error in
        if let error = error {
            print("generateToken error:", error)
        } else if let data = data {
            print("generateToken SUCCESS! bytes =", data.count)
            print("token (b64 prefix):", data.base64EncodedString().prefix(80))
        }
        sem.signal()
    }
    _ = sem.wait(timeout: .now() + 15)
} else {
    print("Skipping generateToken (not supported on this runner)")
}

print("\n=== DeviceIdentity (private framework) ===")
let handle = dlopen("/System/Library/PrivateFrameworks/DeviceIdentity.framework/DeviceIdentity", RTLD_NOW)
if handle == nil {
    print("dlopen DeviceIdentity failed:", String(cString: dlerror()))
    exit(0)
}

typealias UCRTSupportedFn = @convention(c) () -> Bool
if let sym = dlsym(handle, "DeviceIdentityUCRTAttestationSupported") {
    let fn = unsafeBitCast(sym, to: UCRTSupportedFn.self)
    print("DeviceIdentityUCRTAttestationSupported() =", fn())
}

typealias IssueFn = @convention(c) (
    DispatchQueue?,
    NSDictionary,
    @escaping @convention(block) (SecKey?, NSArray?, NSError?) -> Void
) -> Void

guard let issueSym = dlsym(handle, "DeviceIdentityIssueClientCertificateWithCompletion") else {
    print("DeviceIdentityIssueClientCertificateWithCompletion not found")
    exit(0)
}
let issue = unsafeBitCast(issueSym, to: IssueFn.self)

for scrt in [false, true] {
    print("\n--- Requesting BAA cert (scrtAttestation=\(scrt)) ---")
    let opts: NSDictionary = [
        "KeychainLabel": "gh-actions-probe-\(scrt ? "scrt" : "ucrt")",
        "IgnoreExistingKeychainItems": true,
        "scrtAttestation": scrt,
        "ReturnReferenceDate": true,
        "OIDSToInclude": ["1.2.840.113635.100.10.1"],
    ]
    let s = DispatchSemaphore(value: 0)
    issue(nil, opts) { _, certs, err in
        if let err = err {
            print("ERROR:", err)
        } else if let certs = certs {
            print("SUCCESS! count =", certs.count)
            for i in 0..<min(2, certs.count) {
                let cert = certs[i] as! SecCertificate
                let der = SecCertificateCopyData(cert) as Data
                let summary = SecCertificateCopySubjectSummary(cert) as String? ?? "?"
                print("  cert[\(i)]: \(summary) (\(der.count) bytes)")
            }
        } else {
            print("No certs and no error")
        }
        s.signal()
    }
    if s.wait(timeout: .now() + 20) == .timedOut {
        print("TIMED OUT")
    }
}
