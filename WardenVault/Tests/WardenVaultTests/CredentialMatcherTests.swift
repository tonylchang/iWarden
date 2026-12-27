import XCTest
@testable import WardenVault

final class CredentialMatcherTests: XCTestCase {
    private func credential(uris: [String]) -> LoginCredential {
        LoginCredential(id: "1", name: "Example", username: "user", uris: uris)
    }

    private func credential(uris: [String], match: URIMatchType) -> LoginCredential {
        LoginCredential(
            id: "1", name: "Example", username: "user",
            uris: uris.map { LoginURI(uri: $0, match: match) }
        )
    }

    func testBaseDomainExtraction() {
        XCTAssertEqual(CredentialMatcher.baseDomain(fromServiceIdentifier: "https://accounts.example.com/login"), "example.com")
        XCTAssertEqual(CredentialMatcher.baseDomain(fromServiceIdentifier: "example.com"), "example.com")
        XCTAssertEqual(CredentialMatcher.baseDomain(fromServiceIdentifier: "sub.deep.example.co"), "example.co")
        XCTAssertEqual(CredentialMatcher.baseDomain(fromServiceIdentifier: "HTTPS://EXAMPLE.COM"), "example.com")
    }

    func testMatchesSubdomainAgainstBaseDomain() {
        let stored = credential(uris: ["https://example.com"])
        XCTAssertTrue(CredentialMatcher.matches(stored, serviceIdentifier: "https://login.example.com/account"))
        XCTAssertTrue(CredentialMatcher.matches(stored, serviceIdentifier: "example.com"))
    }

    func testDoesNotMatchDifferentDomain() {
        let stored = credential(uris: ["https://example.com"])
        XCTAssertFalse(CredentialMatcher.matches(stored, serviceIdentifier: "https://example.org"))
        XCTAssertFalse(CredentialMatcher.matches(stored, serviceIdentifier: "https://notexample.com"))
    }

    func testEmptyUrisNeverMatch() {
        XCTAssertFalse(CredentialMatcher.matches(credential(uris: []), serviceIdentifier: "example.com"))
    }

    func testRankPutsMatchesFirstThenAlphabetical() {
        let credentials = [
            LoginCredential(id: "1", name: "Zeta", username: "u", uris: ["https://other.com"]),
            LoginCredential(id: "2", name: "Beta", username: "u", uris: ["https://example.com"]),
            LoginCredential(id: "3", name: "Alpha", username: "u", uris: ["https://other.net"]),
        ]
        let ranked = CredentialMatcher.rank(credentials, serviceIdentifier: "https://app.example.com")
        XCTAssertEqual(ranked.map(\.name), ["Beta", "Alpha", "Zeta"])
    }

    // MARK: Public-suffix awareness (the phishing-critical cases)

    func testMultiPartTLDDoesNotCrossMatch() {
        // The core bug: co.uk must not be treated as a registrable domain.
        let bank = credential(uris: ["https://mybank.co.uk"])
        XCTAssertTrue(CredentialMatcher.matches(bank, serviceIdentifier: "https://login.mybank.co.uk"))
        XCTAssertFalse(CredentialMatcher.matches(bank, serviceIdentifier: "https://phish.co.uk"))
        XCTAssertFalse(CredentialMatcher.matches(bank, serviceIdentifier: "https://evil.co.uk"))
    }

    func testPrivateHostingSuffixesDoNotCrossMatch() {
        let pages = credential(uris: ["https://alice.github.io"])
        XCTAssertTrue(CredentialMatcher.matches(pages, serviceIdentifier: "https://alice.github.io/project"))
        XCTAssertFalse(CredentialMatcher.matches(pages, serviceIdentifier: "https://mallory.github.io"))

        let app = credential(uris: ["https://tenant-a.herokuapp.com"])
        XCTAssertFalse(CredentialMatcher.matches(app, serviceIdentifier: "https://tenant-b.herokuapp.com"))
    }

    func testBareSuffixFailsClosed() {
        // A stored/queried value that is itself a public suffix must not match.
        XCTAssertEqual(CredentialMatcher.baseDomain(fromServiceIdentifier: "co.uk"), "")
        let cred = credential(uris: ["co.uk"])
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "anything.co.uk"))
    }

    func testUnparseableIdentifierFailsClosed() {
        // Prior behavior returned the raw string and fed it into suffix
        // matching; now it must yield no host and no match.
        XCTAssertEqual(CredentialMatcher.baseDomain(fromServiceIdentifier: "not a url with spaces"), "")
        let cred = credential(uris: ["garbage .github.com"])
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "https://github.com"))
    }

    func testUserinfoTrickResolvesToRealHost() {
        // https://github.com@evil.com has host evil.com, not github.com.
        let cred = credential(uris: ["https://github.com"])
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "https://github.com@evil.com"))
    }

    // MARK: Per-URI match types

    func testNeverMatchIsHonored() {
        let cred = LoginCredential(
            id: "1", name: "N", username: "u",
            uris: [LoginURI(uri: "https://example.com", match: .never)]
        )
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "https://example.com"))
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "https://login.example.com"))
    }

    func testHostMatchRequiresSameHostAndPort() {
        let cred = LoginCredential(
            id: "1", name: "H", username: "u",
            uris: [LoginURI(uri: "https://example.com:8443", match: .host)]
        )
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://example.com:8443/x"))
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "https://example.com"))          // no port
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "https://sub.example.com:8443")) // different host
    }

    func testExactMatchIsStrict() {
        let cred = LoginCredential(
            id: "1", name: "E", username: "u",
            uris: [LoginURI(uri: "https://example.com/login", match: .exact)]
        )
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://example.com/login"))
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "https://example.com/other"))
    }

    func testMixedMatchTypesAcrossURIs() {
        // One URI says never, another says default domain: the default wins.
        let cred = LoginCredential(
            id: "1", name: "M", username: "u",
            uris: [
                LoginURI(uri: "https://example.com", match: .never),
                LoginURI(uri: "https://example.com", match: .domain),
            ]
        )
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://app.example.com"))
    }

    // MARK: Regex matching stays bounded

    func testRegexMatchStillWorks() {
        let cred = LoginCredential(
            id: "1", name: "R", username: "u",
            uris: [LoginURI(uri: #"^https://(www\.)?example\.com"#, match: .regex)]
        )
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://www.example.com/login"))
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "https://example.org"))
    }

    func testCatastrophicRegexFailsClosedWithinBudget() {
        // Exponential backtracking: (a|a?)+$ against a long non-matching
        // subject. Without the match budget this hangs the (extension)
        // process; with it, matching must fail closed quickly.
        let cred = LoginCredential(
            id: "1", name: "Evil", username: "u",
            uris: [LoginURI(uri: "^(a|a?)+$", match: .regex)]
        )
        let subject = String(repeating: "a", count: 64) + "!"
        let started = Date()
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: subject))
        XCTAssertLessThan(Date().timeIntervalSince(started), 5.0)
    }

    func testOversizedRegexInputsFailClosed() {
        let longPattern = String(repeating: "(a)", count: 2000)
        let cred = LoginCredential(
            id: "1", name: "Long", username: "u",
            uris: [LoginURI(uri: longPattern, match: .regex)]
        )
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "aaa"))

        let anyMatch = LoginCredential(
            id: "2", name: "Any", username: "u",
            uris: [LoginURI(uri: ".*", match: .regex)]
        )
        let hugeSubject = String(repeating: "x", count: 100_000)
        XCTAssertFalse(CredentialMatcher.matches(anyMatch, serviceIdentifier: hugeSubject))
    }

    // MARK: Hostile dynamic-hosting suffixes stay covered

    /// Pins the PSL snapshot's coverage of multi-tenant hosting platforms
    /// where one registrant's subdomain must never match another's. If a
    /// suffix here starts failing, the snapshot regressed.
    func testKnownHostileHostingSuffixesAreSegmented() {
        let suffixes = [
            "github.io", "gitlab.io", "herokuapp.com", "appspot.com",
            "web.app", "firebaseapp.com", "azurewebsites.net",
            "azurestaticapps.net", "cloudfront.net", "s3.amazonaws.com",
            "pages.dev", "workers.dev", "vercel.app", "netlify.app",
            "glitch.me", "repl.co", "fly.dev", "onrender.com", "railway.app",
            "blogspot.com", "wordpress.com", "myshopify.com", "wixsite.com",
            "ngrok.io", "ngrok-free.app", "trycloudflare.com", "webflow.io",
            "readthedocs.io", "amplifyapp.com", "streamlit.app", "hf.space",
            "deno.dev", "supabase.co",
        ]
        for suffix in suffixes {
            XCTAssertEqual(
                PublicSuffixList.registrableDomain(forHost: "tenant-a.\(suffix)"),
                "tenant-a.\(suffix)",
                "\(suffix) must be treated as a public suffix"
            )
            let cred = credential(uris: ["https://tenant-a.\(suffix)"])
            XCTAssertFalse(
                CredentialMatcher.matches(cred, serviceIdentifier: "https://tenant-b.\(suffix)"),
                "credentials for tenant-a.\(suffix) must not be offered on tenant-b.\(suffix)"
            )
        }
    }

    // MARK: Vendored public suffix list

    /// The vendored list must actually load. Without it the rules fall back to
    /// the old curated floor, which silently reopens the cross-registrant
    /// matching this suite exists to prevent — so a packaging mistake has to
    /// fail here rather than degrade matching in the field.
    func testVendoredPublicSuffixListIsBundled() {
        XCTAssertTrue(
            PublicSuffixList.Rules.shared.loadedVendoredList,
            "public_suffix_list.dat did not load from Bundle.module — check Package.swift resources"
        )
        // A rule that exists only in the vendored list, never in the fallback.
        XCTAssertEqual(PublicSuffixList.registrableDomain(forHost: "shop.com.es"), "shop.com.es")
    }

    /// Open-registration second levels: anyone can buy a sibling domain under
    /// these for pocket change, so two registrants under one of them must never
    /// share a base domain. The old curated cross-product enumerated 66 ccTLDs
    /// and every entry below was outside it — `evil.com.es` autofilled the
    /// credential saved for a bank on `mibanco.com.es`. Table-driven on purpose:
    /// the failure mode here is *omission*, so the guard has to be exhaustive.
    func testOpenRegistrationSecondLevelsDoNotCrossMatch() {
        let suffixes = [
            // The ones that were exploitable before the vendored list landed.
            "com.es", "com.co", "com.pt", "com.fr", "co.at", "or.at", "com.hr",
            "co.hu", "co.no", "com.se", "com.de", "eu.org", "uk.com", "us.com",
            "waw.pl", "pp.ru", "on.ca", "co.nz", "com.au", "co.uk",
            // Free dynamic DNS / hosting: the attacker's hostname costs nothing.
            "duckdns.org", "hopto.org", "zapto.org", "myftp.org", "ddns.net",
            "pythonanywhere.com", "blob.core.windows.net", "githubpreview.dev",
        ]
        for suffix in suffixes {
            XCTAssertEqual(
                PublicSuffixList.registrableDomain(forHost: "victim.\(suffix)"),
                "victim.\(suffix)",
                "\(suffix) must be a public suffix, not a registrable domain"
            )
            let cred = credential(uris: ["https://victim.\(suffix)"])
            XCTAssertFalse(
                CredentialMatcher.matches(cred, serviceIdentifier: "https://evil.\(suffix)"),
                "credentials for victim.\(suffix) must not be offered on evil.\(suffix)"
            )
        }
    }

    /// Regional cloud endpoints are per-tenant namespaces. `s3.amazonaws.com`
    /// was listed before but the regional forms were not, so every
    /// `*.amazonaws.com` host collapsed to `amazonaws.com` and cross-matched.
    func testRegionalCloudEndpointsDoNotCrossMatch() {
        let hosts = [
            ("bucket.s3.eu-west-1.amazonaws.com", "evil.s3.eu-west-1.amazonaws.com"),
            ("bucket.s3.us-east-2.amazonaws.com", "evil.s3.us-east-2.amazonaws.com"),
            ("tenant.blob.core.windows.net", "evil.blob.core.windows.net"),
            ("tenant.file.core.windows.net", "evil.file.core.windows.net"),
        ]
        for (victim, attacker) in hosts {
            let cred = credential(uris: ["https://\(victim)"])
            XCTAssertFalse(
                CredentialMatcher.matches(cred, serviceIdentifier: "https://\(attacker)"),
                "credentials for \(victim) must not be offered on \(attacker)"
            )
        }
    }

    /// The list is only useful if ordinary domains still resolve to a base
    /// domain and still match across subdomains — a suffix list that segments
    /// everything would fail closed but break autofill entirely.
    func testOrdinaryDomainsStillMatchAcrossSubdomains() {
        XCTAssertEqual(PublicSuffixList.registrableDomain(forHost: "www.example.com"), "example.com")
        XCTAssertEqual(PublicSuffixList.registrableDomain(forHost: "login.bank.co.uk"), "bank.co.uk")
        XCTAssertEqual(PublicSuffixList.registrableDomain(forHost: "example.com"), "example.com")
        // A bare public suffix has no registrable part: fail closed, not open.
        XCTAssertNil(PublicSuffixList.registrableDomain(forHost: "com.es"))
        XCTAssertNil(PublicSuffixList.registrableDomain(forHost: "co.uk"))

        let cred = credential(uris: ["https://example.com"])
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://www.example.com/login"))
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://accounts.example.com"))
    }

    // MARK: Match-rule hardening

    /// "Starts with" must scope to a path, never widen past the authority.
    /// `normalized` strips the trailing slash, so a saved `https://good.com/`
    /// was a plain string prefix of `https://good.com.evil.com`.
    func testStartsWithCannotWidenPastTheAuthority() {
        let cred = credential(uris: ["https://good.com/"], match: .startsWith)
        for hostile in [
            "https://good.com.evil.com/",
            "https://good.com-evil.com/login",
            "https://good.com.evil.com",
        ] {
            XCTAssertFalse(
                CredentialMatcher.matches(cred, serviceIdentifier: hostile),
                "\(hostile) must not match a startsWith entry for good.com"
            )
        }
        let deep = credential(uris: ["https://accounts.google.com"], match: .startsWith)
        XCTAssertFalse(
            CredentialMatcher.matches(deep, serviceIdentifier: "https://accounts.google.com.phish.tld/")
        )
    }

    /// The rule still has to do its job: same host, path-scoped.
    func testStartsWithStillMatchesPathScopedURLs() {
        let cred = credential(uris: ["https://good.com/app"], match: .startsWith)
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://good.com/app"))
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://good.com/app/settings"))
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://good.com/app?tab=1"))
        XCTAssertFalse(CredentialMatcher.matches(cred, serviceIdentifier: "https://good.com/other"))
    }

    /// An unanchored pattern must not be satisfiable from the query string —
    /// the subject is entirely attacker-chosen.
    func testRegexMustMatchFromTheStartAndSpanTheAuthority() {
        let cred = credential(uris: [#"https://example\.com"#], match: .regex)
        XCTAssertFalse(
            CredentialMatcher.matches(cred, serviceIdentifier: "https://evil.com/?ref=https://example.com"),
            "an unanchored pattern must not match inside the query string"
        )
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://example.com/login"))

        // A pattern covering only part of the authority must not qualify.
        let partial = credential(uris: [#"https://example"#], match: .regex)
        XCTAssertFalse(CredentialMatcher.matches(partial, serviceIdentifier: "https://example.com.evil.tld/"))
    }

    /// An `https` entry must not fill into `http` — that hands the password to
    /// whoever answered the cleartext navigation.
    func testHttpsEntryDoesNotFillIntoHttp() {
        for match in [URIMatchType.domain, .host] {
            let cred = credential(uris: ["https://bank.com"], match: match)
            XCTAssertFalse(
                CredentialMatcher.matches(cred, serviceIdentifier: "http://bank.com"),
                "\(match) must refuse an https -> http downgrade"
            )
            XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: "https://bank.com"))
        }
        // A schemeless stored URI expresses no preference; leave it alone.
        let schemeless = credential(uris: ["bank.com"])
        XCTAssertTrue(CredentialMatcher.matches(schemeless, serviceIdentifier: "http://bank.com"))
        // An http-only entry (a LAN device) keeps working.
        let lan = credential(uris: ["http://192.168.1.1"])
        XCTAssertTrue(CredentialMatcher.matches(lan, serviceIdentifier: "http://192.168.1.1"))
    }

    /// `\` terminates the authority for WHATWG but not for RFC 3986, so
    /// `URLComponents` and a browser disagree about the host. Fail closed
    /// rather than pick a side.
    func testBackslashInAuthorityFailsClosed() {
        let cred = credential(uris: ["https://github.com"])
        for hostile in [#"https://evil.com\@github.com/"#, #"https://evil.com\a@github.com"#] {
            XCTAssertFalse(
                CredentialMatcher.matches(cred, serviceIdentifier: hostile),
                "\(hostile) parses to a different host than a browser would use"
            )
        }
        // A backslash after the authority is just a path character.
        XCTAssertTrue(CredentialMatcher.matches(cred, serviceIdentifier: #"https://github.com/a\b"#))
    }

    /// Wildcard (`*.ck`) and exception (`!www.ck`) rules from the real list
    /// keep working after the swap — these are the two rule types a naive
    /// line-by-line parse gets wrong.
    func testWildcardAndExceptionRules() {
        XCTAssertEqual(PublicSuffixList.registrableDomain(forHost: "www.ck"), "www.ck")
        XCTAssertNil(PublicSuffixList.registrableDomain(forHost: "abc.ck"))
        XCTAssertEqual(PublicSuffixList.registrableDomain(forHost: "site.abc.ck"), "site.abc.ck")
    }

    /// Octets are not domain labels: a saved router address must not match
    /// another address that merely ends the same way.
    func testIPAddressesMatchOnlyThemselves() {
        let router = credential(uris: ["http://192.168.1.10:8080/admin"])
        XCTAssertTrue(CredentialMatcher.matches(router, serviceIdentifier: "http://192.168.1.10"))
        for other in ["http://10.0.1.10", "http://203.0.1.10", "http://192.168.1.11", "http://1.10", "http://10"] {
            XCTAssertFalse(CredentialMatcher.matches(router, serviceIdentifier: other), other)
        }
        let v6 = credential(uris: ["https://[fd00::1]"])
        XCTAssertTrue(CredentialMatcher.matches(v6, serviceIdentifier: "https://[fd00::1]:8443"))
        XCTAssertFalse(CredentialMatcher.matches(v6, serviceIdentifier: "https://[fd00::2]"))
        // A mapped IPv6 address has dots too.
        let mapped = credential(uris: ["https://[::ffff:192.168.1.10]"])
        XCTAssertFalse(CredentialMatcher.matches(mapped, serviceIdentifier: "https://[::ffff:10.0.1.10]"))
        // Names with numeric labels are still names.
        XCTAssertEqual(PublicSuffixList.registrableDomain(forHost: "a.163.com"), "163.com")
    }
}
