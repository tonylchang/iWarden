import Foundation

/// The Public Suffix List, used to compute the registrable ("base") domain of
/// a host, so AutoFill matching cannot treat a shared public suffix (`co.uk`,
/// `github.io`, `duckdns.org`) as if it were a registrable domain and offer
/// one tenant's credential on another tenant's site.
///
/// The rules come from the real list, vendored verbatim at
/// `Resources/public_suffix_list.dat` (https://publicsuffix.org, MPL-2.0 —
/// the file keeps its own license header; see `docs/design/PUBLIC_SUFFIX_LIST.md`
/// for the refresh procedure). Both the ICANN and PRIVATE sections are used:
/// the PRIVATE section is what separates `alice.github.io` from
/// `evil.github.io`, and multi-tenant platforms live there.
///
/// This replaces an earlier hand-curated cross-product. That set was correct
/// in its *algorithm* but incomplete in its *coverage* — it enumerated 66
/// ccTLDs, so open-registration second levels it happened to omit (`com.es`,
/// `com.co`, `co.at`, `eu.org`) collapsed to a bare suffix and cross-matched.
/// Over-generating entries fails safe; omitting them fails **open**, which is
/// why a curated list is the wrong shape for this job. ``curatedFallback``
/// survives only as a floor for the (never-observed) case where the resource
/// cannot be loaded, so a packaging error degrades to the old behavior rather
/// than to no segmentation at all.
enum PublicSuffixList {
    /// The registrable domain (public suffix + one label) of `host`, or nil
    /// when the host *is* a public suffix (or has no registrable part), so the
    /// caller fails closed instead of matching on a bare suffix.
    ///
    /// An IP address has no registrable domain, so it is returned whole:
    /// treating its octets as labels would reduce `192.168.1.10` to `1.10` and
    /// match every other address with that ending.
    static func registrableDomain(forHost host: String) -> String? {
        if isIPAddress(host) { return host.lowercased() }
        let labels = host
            .lowercased()
            .split(separator: ".", omittingEmptySubsequences: true)
            .map(String.init)
        guard !labels.isEmpty else { return nil }

        let rules = Rules.shared
        // Default rule: the last label is the public suffix (a TLD).
        var suffixLength = 1
        for index in 0..<labels.count {
            let tail = labels[index...]
            let tailString = tail.joined(separator: ".")
            let tailCount = labels.count - index
            if rules.exceptions.contains(tailString) {
                // "!suffix": the registrable domain is the suffix itself, i.e.
                // the public part is one label shorter than the tail.
                suffixLength = max(suffixLength, tailCount - 1)
            } else if rules.exactSuffixes.contains(tailString) {
                suffixLength = max(suffixLength, tailCount)
            } else if tailCount >= 2 {
                // Wildcard rule "*.parent": any single label under `parent`.
                let parent = labels[(index + 1)...].joined(separator: ".")
                if rules.wildcardParents.contains(parent) {
                    suffixLength = max(suffixLength, tailCount)
                }
            }
        }

        guard labels.count > suffixLength else { return nil }
        let start = labels.count - suffixLength - 1
        return labels[start...].joined(separator: ".")
    }

    /// IPv6 hosts contain a colon. For IPv4, follow WHATWG: a host whose last
    /// label is numeric (decimal or `0x` hex) is an address, including short
    /// forms such as `127.1`. No real top-level domain is numeric.
    private static func isIPAddress(_ host: String) -> Bool {
        if host.contains(":") { return true }
        guard let last = host.lowercased().split(separator: ".").last else { return false }
        if last.allSatisfy({ $0.isASCII && $0.isNumber }) { return true }
        return last.hasPrefix("0x") && last.dropFirst(2).allSatisfy { $0.isASCII && $0.isHexDigit }
    }

    // MARK: Rule storage

    /// The parsed list. Built once, lazily — the AutoFill extension pays for it
    /// only if it actually matches a credential, and `static let` gives a
    /// thread-safe single initialization.
    struct Rules {
        let exactSuffixes: Set<String>
        let wildcardParents: Set<String>
        let exceptions: Set<String>

        /// Whether the vendored list loaded. Pinned by a test so a packaging
        /// mistake surfaces as a failure rather than silently degrading matching.
        let loadedVendoredList: Bool

        static let shared = Rules()

        init() {
            var exact = PublicSuffixList.curatedFallback
            var wildcards: Set<String> = [
                "ck", "bd", "er", "fj", "fk", "gu", "kh", "mm", "np", "pg", "ye",
                "platform.sh", "compute.amazonaws.com", "compute-1.amazonaws.com",
            ]
            var exceptionRules: Set<String> = ["www.ck"]
            var loaded = false

            if let text = Self.vendoredListText() {
                loaded = true
                for line in text.split(whereSeparator: \.isNewline) {
                    // `whitespacesAndNewlines`, not `whitespaces`: a CRLF copy
                    // of the list would otherwise leave a trailing \r on every
                    // rule and silently match nothing.
                    let rule = line.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    // The list is comment-annotated ("//") and blank-separated;
                    // section markers are comments too, and both the ICANN and
                    // PRIVATE sections apply here.
                    if rule.isEmpty || rule.hasPrefix("//") { continue }
                    if rule.hasPrefix("!") {
                        exceptionRules.insert(String(rule.dropFirst()))
                    } else if rule.hasPrefix("*.") {
                        wildcards.insert(String(rule.dropFirst(2)))
                    } else {
                        exact.insert(rule)
                    }
                }
            }

            exactSuffixes = exact
            wildcardParents = wildcards
            exceptions = exceptionRules
            loadedVendoredList = loaded
        }

        private static func vendoredListText() -> String? {
            guard let url = Bundle.module.url(forResource: "public_suffix_list", withExtension: "dat"),
                  let text = try? String(contentsOf: url, encoding: .utf8) else {
                return nil
            }
            return text
        }
    }

    /// Floor for the case where the vendored list cannot be loaded: the
    /// hand-curated set this file used before, so a packaging error degrades
    /// to the previous behavior instead of to no segmentation at all. It is
    /// always unioned into the parsed rules, never used on its own when the
    /// resource is present. Over-generation here only makes matching stricter,
    /// so adding to it is safe; relying on it is not (see the type doc).
    private static let curatedFallback: Set<String> = {
        let secondLevels = [
            "co", "com", "net", "org", "gov", "edu", "ac", "mil", "gob", "gouv",
            "or", "ne", "go", "nom", "info", "biz", "name", "sch", "gen", "ltd",
            "plc", "me", "asn", "id", "in", "web", "school", "k12",
        ]
        let countries = [
            "uk", "au", "nz", "br", "cn", "tr", "mx", "ar", "in", "sg", "my",
            "ph", "id", "tw", "hk", "za", "ng", "ke", "pk", "bd", "lk", "np",
            "eg", "sa", "il", "jp", "kr", "ua", "pl", "ru", "gr", "cy", "th",
            "vn", "ve", "pe", "ec", "uy", "do", "gt", "tz", "ug", "gh", "zm",
            "zw", "mz", "na", "bw", "ma", "dz", "tn", "ae", "qa", "kw", "om",
            "jo", "lb", "bh", "cr", "pa", "bo", "py", "ni", "hn", "sv", "et",
        ]
        var suffixes = Set<String>()
        for country in countries {
            for level in secondLevels {
                suffixes.insert("\(level).\(country)")
            }
        }
        // Explicit ICANN entries not captured by the cross-product, plus the
        // Japanese/Korean style labels and a handful of common private
        // (hosting) suffixes where cross-tenant phishing is a real risk.
        suffixes.formUnion([
            // UK
            "ltd.uk", "plc.uk", "mod.uk", "nhs.uk", "police.uk", "sch.uk",
            // Japan
            "ne.jp", "or.jp", "go.jp", "ac.jp", "ad.jp", "ed.jp", "gr.jp", "lg.jp",
            // Korea
            "re.kr", "pe.kr", "go.kr", "mil.kr", "ac.kr",
            // New Zealand
            "geek.nz", "kiwi.nz", "maori.nz", "iwi.nz",
            // Private / hosting suffixes (each label under these is a separate
            // registrant, so they must not collapse to the platform domain).
            "github.io", "githubusercontent.com", "gitlab.io", "pages.github.io",
            "herokuapp.com", "herokudns.com", "herokussl.com",
            "appspot.com", "cloudfunctions.net", "web.app", "firebaseapp.com",
            "azurewebsites.net", "azureedge.net", "cloudapp.net", "azurestaticapps.net",
            "cloudfront.net", "s3.amazonaws.com", "elasticbeanstalk.com",
            "pages.dev", "workers.dev", "r2.dev",
            "vercel.app", "now.sh", "netlify.app", "netlify.com",
            "glitch.me", "repl.co", "replit.dev", "surge.sh", "gitpod.io",
            "ondigitalocean.app", "fly.dev", "onrender.com", "railway.app",
            "wordpress.com", "blogspot.com", "myshopify.com", "wixsite.com",
            "notion.site", "translate.goog", "firebaseio.com", "web.core.windows.net",
            "ngrok.io", "ngrok-free.app", "ngrok-free.dev", "trycloudflare.com",
            "webflow.io", "readthedocs.io", "amplifyapp.com", "streamlit.app",
            "hf.space", "deno.dev", "supabase.co",
        ])
        return suffixes
    }()
}
