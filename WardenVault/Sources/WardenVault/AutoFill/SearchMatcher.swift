import Foundation

/// Case- and diacritic-insensitive substring matching for the AutoFill
/// picker's search fields.
///
/// The pickers match several fields per credential on every keystroke;
/// re-deriving locale-aware case folding for each comparison is the
/// expensive part. A `SearchMatcher` folds the query once, and `matches`
/// folds each candidate once as it is checked.
struct SearchMatcher {
    private let foldedQuery: String

    init(_ query: String) {
        foldedQuery = query.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
    }

    /// Whether `candidate` contains the query, case- and diacritic-insensitively.
    func matches(_ candidate: String) -> Bool {
        guard !foldedQuery.isEmpty else { return true }
        if candidate.range(of: foldedQuery, options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive],
                           locale: .current) != nil { return true }
        // Also try the folded candidate: folding can change length/shape
        // (e.g. composed accents), and the query itself is folded.
        return candidate.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
            .contains(foldedQuery)
    }

    /// Whether any of `candidates` matches.
    func matches(any candidates: [String]) -> Bool {
        candidates.contains(where: matches)
    }
}
