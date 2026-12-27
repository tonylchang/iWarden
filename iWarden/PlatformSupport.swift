import SwiftUI
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

extension Image {
    /// Decodes downloaded image data into a SwiftUI `Image` on either
    /// platform (UIImage on iOS, NSImage on macOS).
    init?(platformData data: Data) {
        #if canImport(UIKit)
        guard let image = UIImage(data: data) else { return nil }
        self.init(uiImage: image)
        #elseif canImport(AppKit)
        guard let image = NSImage(data: data) else { return nil }
        self.init(nsImage: image)
        #else
        return nil
        #endif
    }
}

// Cross-platform shims so the SwiftUI views compile on both iOS and macOS.
// The iOS-only text-input hints and navigation/toolbar affordances are
// funnelled through these helpers; the `#if` lives here instead of at every
// call site.

extension View {
    /// `navigationBarTitleDisplayMode(.inline)` on iOS; a no-op on macOS,
    /// which has no navigation bar.
    @ViewBuilder
    func inlineNavigationTitle() -> some View {
        #if os(iOS)
        navigationBarTitleDisplayMode(.inline)
        #else
        self
        #endif
    }

    /// A title for a view presented as a **modal sheet**: shown inline in the
    /// nav bar on iOS, and omitted on macOS — where a sheet's `navigationTitle`
    /// renders as a thick white band above the content while the sheet's own
    /// buttons sit in the bottom action bar. Use plain `.navigationTitle` for
    /// *pushed* views, whose title is meaningful navigation context.
    @ViewBuilder
    func sheetTitle(_ title: String) -> some View {
        #if os(iOS)
        navigationTitle(title).navigationBarTitleDisplayMode(.inline)
        #else
        self
        #endif
    }

    /// Pins a macOS sheet to a deliberate size. macOS sizes sheets to their
    /// content's *ideal* size, and a Form's ideal width is effectively
    /// unbounded — without this, form sheets balloon past their parent window
    /// and clip their leading labels. Content taller than `height` scrolls
    /// (the Form is a scroll view). No-op on iOS, where detents govern size.
    @ViewBuilder
    func macSheetFrame(width: CGFloat, height: CGFloat) -> some View {
        #if os(macOS)
        frame(width: width, height: height)
        #else
        self
        #endif
    }

    /// A sheet that opens at medium height but can expand — content taller
    /// than medium (keyboard up, large Dynamic Type) isn't clipped. macOS
    /// sizes sheets to their content.
    @ViewBuilder
    func mediumDetent() -> some View {
        #if os(iOS)
        presentationDetents([.medium, .large])
        #else
        self
        #endif
    }
}

/// Semantic text-field roles. Each maps to the platform's available input
/// hints — keyboard type, autocapitalization, and content type on iOS;
/// only the content types macOS supports (plus autocorrection) on macOS.
enum FieldRole {
    case username, password, newPassword, oneTimeCode, url
    case emailLogin, email, plain, number, creditCard, phone
    case personName, givenName, middleName, familyName, organization
    case street1, street2, city, state, postalCode, country
    /// iWarden's own unlock secrets — master password and PIN. Distinct from
    /// `.password` so the system password manager never offers to fill them
    /// (UX-09): a password manager must not ask another password manager for
    /// its master key. `.oneTimeCode` is the content type that opts a secure
    /// field out of password AutoFill on both platforms without the
    /// keychain/strong-password UI that `.password` and `.newPassword`
    /// invite; code AutoFill only engages off incoming SMS, which never
    /// targets these fields. (Same treatment as the extensions'
    /// `suppressesSystemAutoFill()`.)
    case unlockSecret, unlockPin
}

extension View {
    @ViewBuilder
    func fieldRole(_ role: FieldRole) -> some View {
        #if os(iOS)
        switch role {
        case .username: textContentType(.username).textInputAutocapitalization(.never).autocorrectionDisabled()
        case .password: textContentType(.password)
        case .newPassword: textContentType(.newPassword)
        case .oneTimeCode: keyboardType(.numberPad).textContentType(.oneTimeCode)
        case .url: keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
        case .emailLogin: textContentType(.username).keyboardType(.emailAddress).textInputAutocapitalization(.never).autocorrectionDisabled()
        case .email: textContentType(.emailAddress).keyboardType(.emailAddress).textInputAutocapitalization(.never)
        case .plain: textInputAutocapitalization(.never).autocorrectionDisabled()
        case .number: keyboardType(.numberPad)
        case .creditCard: textContentType(.creditCardNumber).keyboardType(.numberPad)
        case .phone: textContentType(.telephoneNumber).keyboardType(.phonePad)
        case .personName: textContentType(.name)
        case .givenName: textContentType(.givenName)
        case .middleName: textContentType(.middleName)
        case .familyName: textContentType(.familyName)
        case .organization: textContentType(.organizationName)
        case .street1: textContentType(.streetAddressLine1)
        case .street2: textContentType(.streetAddressLine2)
        case .city: textContentType(.addressCity)
        case .state: textContentType(.addressState)
        case .postalCode: textContentType(.postalCode)
        case .country: textContentType(.countryName)
        case .unlockSecret: textContentType(.oneTimeCode)
        case .unlockPin: keyboardType(.numberPad).textContentType(.oneTimeCode)
        }
        #else
        switch role {
        case .username: textContentType(.username).autocorrectionDisabled()
        case .password: textContentType(.password)
        case .oneTimeCode, .unlockSecret, .unlockPin: textContentType(.oneTimeCode)
        case .url, .emailLogin, .email, .plain: autocorrectionDisabled()
        default: self
        }
        #endif
    }
}

#if os(macOS)
/// Colors a sidebar row's icon and title explicitly, so both track the runtime
/// accent picker instead of the static `AccentColor` asset.
///
/// A macOS sidebar `List` paints its item glyphs with `Color.accentColor` — the
/// baked-in asset (grape) — which neither the root `.tint` nor the user's
/// picked accent can override. Left alone, every *unselected* icon stayed
/// grape while the rest of the app followed the picker, so a non-default
/// accent read as "grape underneath the accent." Restyling the label with
/// explicit foreground
/// colors overrides that: the icon becomes the picked accent, the title stays
/// primary, and a selected row flips both to white to sit on the accent pill.
private struct AccentSidebarLabelStyle: LabelStyle {
    let selected: Bool
    let accent: Color
    func makeBody(configuration: Configuration) -> some View {
        Label {
            configuration.title.foregroundStyle(selected ? Color.white : Color.primary)
        } icon: {
            configuration.icon.foregroundStyle(selected ? Color.white : accent)
        }
    }
}
#endif

extension View {
    /// macOS: makes a sidebar row track the picked accent — the icon is painted
    /// in the accent (see ``AccentSidebarLabelStyle``), and a **selected** row
    /// additionally gets an opaque accent pill with white label text, since the
    /// native selection highlight follows the static asset, not the runtime
    /// `.tint`. A no-op on iOS, where the tint already drives both. Shared by the
    /// vault sidebar and the Settings category list.
    @ViewBuilder
    func accentSidebarSelection(_ selected: Bool, _ accent: Color) -> some View {
        #if os(macOS)
        if selected {
            labelStyle(AccentSidebarLabelStyle(selected: true, accent: accent))
                .listRowBackground(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(accent)
                        .padding(.horizontal, 6)
                )
        } else {
            labelStyle(AccentSidebarLabelStyle(selected: false, accent: accent))
        }
        #else
        self
        #endif
    }
}

/// Fades a control when its environment is disabled. The system's
/// `.borderedProminent` style keeps essentially its full accent fill in the
/// disabled state (macOS dims only the label), so a disabled Unlock button
/// still reads tappable (UX-10) — there is no tint override to remove; this
/// is the stock rendering. Place this *before* `.disabled(_:)` in the
/// modifier chain so the disabled flag reaches it through the environment.
private struct DimsWhenDisabled: ViewModifier {
    @Environment(\.isEnabled) private var isEnabled

    func body(content: Content) -> some View {
        content.opacity(isEnabled ? 1 : 0.5)
    }
}

extension View {
    /// See ``DimsWhenDisabled`` — makes a prominent button's disabled state
    /// visibly distinct.
    func dimsWhenDisabled() -> some View { modifier(DimsWhenDisabled()) }
}

extension ToolbarItemPlacement {
    /// Leading navigation-bar items on iOS; the leading toolbar slot on macOS.
    static var iwLeading: ToolbarItemPlacement {
        #if os(iOS)
        .topBarLeading
        #else
        .navigation
        #endif
    }

    /// Trailing navigation-bar items on iOS; the primary-action slot on macOS.
    static var iwTrailing: ToolbarItemPlacement {
        #if os(iOS)
        .topBarTrailing
        #else
        .primaryAction
        #endif
    }
}
