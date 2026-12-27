# Public Suffix List

AutoFill's `.domain` match rule (the default for every URI) compares the
*registrable domain* of the saved URI against the one the OS hands the
extension. Getting that boundary wrong is the difference between "your bank's
password is offered on your bank" and "your bank's password is offered on a
domain someone bought for $10".

## Why the list is vendored

`WardenVault/Sources/WardenVault/Resources/public_suffix_list.dat` is the real
list from https://publicsuffix.org, vendored verbatim.

This replaced a hand-curated cross-product (28 second-level labels × 66
countries, plus explicit hosting entries). That set's *algorithm* was correct —
longest-rule-wins, wildcard and exception handling, fail-closed on a bare
suffix — and its own header argued it "errs on the side of more segmentation,
which fails safe."

That argument only covers over-generation. **Omission fails open.** The 66
countries did not include Spain, so `com.es` was never a public suffix, so
`mibanco.com.es` and `evil.com.es` both reduced to `com.es` and matched. The
same held for `com.co`, `co.at`, `eu.org` (free), and the free dynamic-DNS
suffixes `duckdns.org` / `hopto.org`, plus every regional AWS and Azure
endpoint (`s3.amazonaws.com` was listed; `s3.eu-west-1.amazonaws.com` was not,
so all of `*.amazonaws.com` collapsed to `amazonaws.com`).

A list whose failure mode is "the entry nobody thought of" cannot be
hand-maintained. The upstream list is maintained by the people who operate
these namespaces.

Both the ICANN and PRIVATE sections are used. The PRIVATE section is what
separates `alice.github.io` from `evil.github.io`; dropping it would reopen the
multi-tenant hosting cases.

## Cost

~10,200 rules (281 wildcards, 8 exceptions), 333 KB on disk. Parsed lazily into
three `Set<String>`s on first match — the AutoFill extension pays for it only
if it actually matches a credential, and `static let` gives a thread-safe
single initialization. The earlier memory objection to vendoring assumed an
eager load of the raw text.

`PublicSuffixList.curatedFallback` survives as a floor for the case where the
resource fails to load: a packaging error then degrades to the old behavior
rather than to no segmentation at all. `testVendoredPublicSuffixListIsBundled`
fails if the resource is missing, so that path should never be taken in a
shipped build.

## Refreshing

```sh
scripts/refresh_public_suffix_list.sh
swift test --package-path WardenVault --filter CredentialMatcher
```

The script downloads from the canonical URL only (publicsuffix.org asks that
the list not be pulled from VCS mirrors) and refuses to overwrite with a
truncated or comment-only response. Commit the `VERSION:`/`COMMIT:` header
change along with the data so the snapshot's provenance is in the history.

Refresh when a new multi-tenant platform matters to users, or roughly
quarterly. There is no automatic update at runtime: the list is a security
boundary, so it ships pinned and reviewed rather than fetched.

## License

The list is MPL-2.0. The file keeps its own license header, which is what
MPL-2.0's file-level copyleft requires; this is how every browser ships it and
it is compatible with App Store distribution and this project's license.

## Tests

`CredentialMatcherTests` pins the behavior:

- `testVendoredPublicSuffixListIsBundled` — the resource actually loads.
- `testOpenRegistrationSecondLevelsDoNotCrossMatch` — table-driven over the
  ccTLD second levels that were exploitable before the swap. Table-driven on
  purpose: the failure mode is omission, so the guard has to be exhaustive.
- `testRegionalCloudEndpointsDoNotCrossMatch` — regional AWS/Azure endpoints.
- `testKnownHostileHostingSuffixesAreSegmented` — multi-tenant platforms.
- `testOrdinaryDomainsStillMatchAcrossSubdomains` — the other direction: a list
  that segmented everything would fail closed but break autofill entirely.
- `testWildcardAndExceptionRules` — `*.ck` / `!www.ck`, the two rule types a
  naive line-by-line parse gets wrong.

Assertions must follow upstream, not intuition. `github.dev` looks like it
should be a suffix and is not (upstream has `githubpreview.dev`); hand-adding
it would reintroduce exactly the drift this change removes.
